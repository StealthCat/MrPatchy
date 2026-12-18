"""Failed, blocked and missed patch attempts reach the server page and dashboard (#3283)."""
import json

from app import operations, patch_attention, worker
from app.db import Session, Host, Job
from app.scheduling import PatchRun, PatchSchedule

REFUSAL = ('Pre-patch health failed: automatic reboot/rollback requires clean service health; '
           'no package changes attempted: ["logrotate.service"]')


def host(s, host_id, **values):
    s.add(Host(id=host_id, name=values.pop('name', host_id), address='192.0.2.1', fingerprint='test', **values))


def job(s, job_id, host_id, state, created, output='', action='patch'):
    s.add(Job(id=job_id, host_id=host_id, action=action, state=state, created=created, output=output, payload={}))


def run(s, run_id, host_id, state, due, detail='', job_id='', schedule_id='nightly'):
    s.add(PatchRun(id=run_id, schedule_id=schedule_id, revision=1, host_id=host_id, trigger='window',
                   due=due, expires=due+3600, state=state, detail=detail, job_id=job_id))


def items(client):
    result = client.get('/api/patch-attention')
    assert result.status_code == 200
    body = result.json()
    assert body['total'] == len(body['items']) + body['more']
    return {item['host_id']: item for item in body['items']}


def test_failed_service_refusal_is_reported_for_the_server(admin):
    with Session() as s:
        host(s, 'web', name='web-1')
        s.add(PatchSchedule(id='nightly', policy={'name': 'Nightly'}))
        job(s, 'j1', 'web', 'failed', 100, REFUSAL)
        run(s, 'r1', 'web', 'failed', 90, REFUSAL, job_id='j1')
        s.commit()
    item = items(admin)['web']
    assert item['name'] == 'web-1' and item['state'] == 'failed' and item['label'] == 'Patching failed'
    assert item['units'] == ['logrotate.service']
    assert item['summary'] == 'Patching did not run: logrotate.service is in a failed state. No package changes were attempted.'
    assert item['detail'] == REFUSAL and item['job_id'] == 'j1'
    assert item['source'] == 'schedule' and item['schedule_name'] == 'Nightly'


def test_the_worker_refusal_text_is_what_gets_reported(admin, monkeypatch):
    """End to end: a real pre-patch refusal for a failed unit, not a hand-written record."""
    policy = {'reboot': True, 'rollback': False}
    with Session() as s:
        host(s, 'real')
        s.add(Job(id='real-job', host_id='real', action='patch',
                  payload={'packages': ['demo=2'], '_depends_on': [], '_recovery_policy': policy}))
        s.commit()
    sample = {'failed_units': 'logrotate.service loaded failed failed Rotate log files', 'collector_active': True, 'reboot_required': False}
    monkeypatch.setattr(worker.ssh, 'call', lambda h, request, **kw: sample if request['action'] == 'health' else {})
    monkeypatch.setattr(worker, 'save_inventory', lambda *args: None)
    monkeypatch.setattr(worker, 'validate_patch', lambda *args: None)
    monkeypatch.setattr(operations, 'recovery_policy', lambda *args: policy)
    worker.execute('real-job')
    item = items(admin)['real']
    assert item['units'] == ['logrotate.service'] and item['source'] == 'manual'
    assert item['summary'].startswith('Patching did not run: logrotate.service is in a failed state.')


def test_a_later_successful_attempt_clears_it(admin):
    with Session() as s:
        host(s, 'a'); host(s, 'b'); host(s, 'c')
        job(s, 'a1', 'a', 'failed', 100, REFUSAL); job(s, 'a2', 'a', 'complete', 200)
        job(s, 'b1', 'b', 'complete', 100); job(s, 'b2', 'b', 'failed', 200, 'boom')
        # A scheduled run that found nothing to install is a newer, clean outcome.
        job(s, 'c1', 'c', 'failed', 100, 'boom'); run(s, 'c2', 'c', 'no_updates', 200)
        s.commit()
    found = items(admin)
    assert set(found) == {'b'}
    assert found['b']['summary'] == 'The last patch attempt failed.' and found['b']['detail'] == 'boom'


def test_open_and_cancelled_attempts_neither_raise_nor_clear(admin):
    with Session() as s:
        host(s, 'a'); host(s, 'b')
        job(s, 'a1', 'a', 'failed', 100, 'boom'); job(s, 'a2', 'a', 'queued', 200); job(s, 'a3', 'a', 'cancelled', 300)
        job(s, 'b1', 'b', 'cancelled', 100); job(s, 'b2', 'b', 'running', 200)
        # Only patch jobs count: a failed repository check is not a patch outcome.
        job(s, 'b3', 'b', 'failed', 300, 'boom', action='refresh')
        s.commit()
    assert set(items(admin)) == {'a'}


def test_runs_that_never_reached_a_job_are_reported(admin):
    with Session() as s:
        for name in ('blocked', 'missed', 'refresh'): host(s, name)
        run(s, 'r1', 'blocked', 'blocked', 100, 'Recovery policy differs from the approved schedule; review and save the schedule')
        run(s, 'r2', 'missed', 'skipped', 100, 'Start window expired: Waiting for the server maintenance window')
        run(s, 'r3', 'refresh', 'failed', 100, 'Repository refresh failed: signature')
        s.commit()
    found = items(admin)
    assert {k: v['label'] for k, v in found.items()} == {
        'blocked': 'Patching blocked', 'missed': 'Patch window missed', 'refresh': 'Patching failed'}
    assert all(item['source'] == 'schedule' and item['job_id'] == '' for item in found.values())
    assert found['missed']['detail'].startswith('Start window expired')


def test_disabled_and_deleted_servers_are_excluded(admin):
    with Session() as s:
        host(s, 'on'); host(s, 'off', enabled=False); host(s, 'gone', deleted_at=5.0)
        for name in ('on', 'off', 'gone'): job(s, 'j-'+name, name, 'failed', 100, 'boom')
        s.commit()
    assert set(items(admin)) == {'on'}


def test_restricted_scope_filters_before_pagination(admin, monkeypatch):
    from app.main import app, viewer_user
    with Session() as s:
        for i in range(3):
            host(s, str(i))
            job(s, 'job-' + str(i), str(i), 'failed', 100 + i, 'reason-' + str(i))
        s.commit()
    monkeypatch.setitem(app.dependency_overrides, viewer_user, lambda: {'role': 'viewer', 'service_hosts': ['0']})
    assert set(items(admin)) == {'0'}
    assert admin.get('/api/patch-attention?offset=1').json() == {'items': [], 'total': 1, 'more': 0}
    monkeypatch.setitem(app.dependency_overrides, viewer_user, lambda: {'role': 'viewer', 'service_hosts': []})
    assert items(admin) == {}


def test_listing_is_bounded_and_counts_the_rest(admin):
    with Session() as s:
        for index in range(5):
            host(s, 'h%d' % index); job(s, 'j%d' % index, 'h%d' % index, 'failed', 100+index, 'x'*5000+'END')
        s.commit()
        result = patch_attention.current(s, patch_attention.select(Host.id), limit=2)
    assert result['total'] == 5 and result['more'] == 3
    last = admin.get('/api/patch-attention?offset=4').json()
    assert last['total'] == 5 and last['more'] == 0
    assert [item['host_id'] for item in last['items']] == ['h0']
    assert admin.get('/api/patch-attention?offset=6').json() == {'items': [], 'total': 5, 'more': 0}
    assert admin.get('/api/patch-attention?offset=-1').status_code == 422
    assert [item['host_id'] for item in result['items']] == ['h4', 'h3']
    assert all(len(item['detail']) == 1000 and item['detail'].endswith('END') for item in result['items'])


def test_a_long_receipt_does_not_hide_the_recorded_reason(admin):
    """The worker stores the reason first and the receipt after it; a long receipt must not replace it (#3365)."""
    comparison = {'new_failed_units': ['nginx.service'], 'pre_existing_failed_units': [], 'remaining_failed_units': ['nginx.service'],
                  'recovered_units': [], 'collector_active': True, 'passed': False}
    log = ''.join('Created symlink /etc/systemd/system/multi-user.target.wants/foo%d.service -> /lib/systemd/system/foo%d.service.\n' % (i, i) for i in range(30))
    reason = 'Post-patch service health regressed; rollout stopped: '+json.dumps(comparison)
    with Session() as s:
        host(s, 'web')
        job(s, 'j1', 'web', 'failed', 100, reason+'\nPatch receipt: '+json.dumps({'output': log})+' END')
        host(s, 'many')
        job(s, 'j2', 'many', 'failed', 100, 'Pre-patch health failed: automatic reboot/rollback requires clean service health; no package changes attempted: '
            + json.dumps(['unit-with-a-long-name-%03d.service' % i for i in range(60)])+'\n')
        s.commit()
    found = items(admin)
    item = found['web']
    assert item['units'] == ['nginx.service']
    assert item['summary'] == 'Updates were installed, then service health regressed. Units named: nginx.service.'
    assert item['detail'].startswith(reason+'\n') and item['detail'].endswith(' END') and len(item['detail']) <= 1000
    assert found['many']['summary'].startswith('Patching did not run: unit-with-a-long-name-000.service,')
    assert found['many']['detail'].startswith('Pre-patch health failed') and len(found['many']['detail']) <= 1000


def test_unit_names_and_summaries():
    regressed = 'Post-patch service health regressed; rollout stopped: '+json.dumps({'new_failed_units': ['nginx.service', 'php8.3-fpm.service']})
    assert patch_attention.units(regressed) == ['nginx.service', 'php8.3-fpm.service']
    assert patch_attention.summary('failed', regressed) == 'Updates were installed, then service health regressed. Units named: nginx.service, php8.3-fpm.service.'
    assert patch_attention.units('E: failed to fetch http://example.service.invalid/x') == []
    assert patch_attention.units('') == [] and patch_attention.units(None) == []
    assert patch_attention.summary('failed', 'Pre-patch health failed: collector is inactive; no package changes attempted').startswith('Patching did not run: the collector')
    assert patch_attention.summary('skipped', 'anything') == patch_attention.SUMMARIES['skipped']
    two = 'Pre-patch health failed: x: ["a.service", "b.timer"]'
    assert 'a.service, b.timer are in a failed state' in patch_attention.summary('failed', two)


def test_viewers_can_read_it_and_it_requires_a_session(client, admin):
    assert admin.get('/api/patch-attention').json() == {'items': [], 'total': 0, 'more': 0}
    client.cookies.clear()
    assert client.get('/api/patch-attention').status_code in (401, 403)
