"""Recorded patch reasons survive calendar aggregation, job races and server scoping."""
import pytest
from sqlalchemy import event
from app import scheduling as sched
from app.db import Session, Host, Job, engine
from app.identity import User


@pytest.fixture
def results(admin):
    with Session() as s:
        for host in ('alpha', 'beta'):
            s.add(Host(id=host, name=host, address='192.0.2.1', fingerprint='fixture', state='online',
                       last_seen=10, inventory={'fixture': True}))
        s.add(sched.PatchSchedule(id='schedule', policy={'name': 'Daily updates', 'enabled': False}, revision=1, updated=0))
        s.add(Job(id='patch-beta', host_id='beta', action='patch', state='failed', output='Package manager could not acquire the lock', payload={'secret': 'not public'}))
        s.add(Job(id='refresh-alpha', host_id='alpha', action='refresh', state='failed', output='Repository signature expired'))
        s.add(sched.PatchRun(id='blocked', schedule_id='schedule', revision=1, host_id='alpha', trigger='regular', due=10, expires=90,
                            state='blocked', detail='Recovery policy differs from the approved schedule'))
        s.add(sched.PatchRun(id='late-job', schedule_id='schedule', revision=1, host_id='beta', trigger='regular', due=10, expires=90,
                            state='queued', detail='Updates queued', job_id='patch-beta'))
        s.add(sched.PatchRun(id='refresh', schedule_id='schedule', revision=1, host_id='alpha', trigger='high', due=12, expires=92,
                            state='failed', detail='Repository refresh did not complete; inspect Activity', refresh_id='refresh-alpha'))
        s.add(sched.PatchRun(id='legacy', schedule_id='schedule', revision=1, host_id='alpha', trigger='critical', due=14, expires=94,
                            state='failed', detail=''))
        s.commit()
    return admin


def test_calendar_explains_blocks_and_fresh_job_failure_in_one_extra_query(results):
    statements=[]
    def capture(conn,cursor,statement,*args): statements.append(statement)
    event.listen(engine, 'before_cursor_execute', capture)
    try:
        with Session() as s: events=sched.calendar(s, 1, 100)
    finally: event.remove(engine, 'before_cursor_execute', capture)
    regular=next(e for e in events if e['trigger']=='regular')
    assert regular['states']=={'blocked': 1, 'failed': 1}
    assert {r['detail'] for r in regular['reasons']}=={
        'Recovery policy differs from the approved schedule', 'Package manager could not acquire the lock'}
    assert next(e for e in events if e['id']=='refresh')['reasons'][0]['detail']=='Repository signature expired'
    assert next(e for e in events if e['id']=='legacy')['reasons'][0]['detail']=='Reason was not recorded for this run.'
    assert len(statements)==3  # schedules, state counts, reason counts; no per-server/job SELECTs


def test_results_paginate_and_bind_operation_links_to_the_run_host(results):
    page=results.get('/api/schedules/results', params={'event_id':'schedule:10', 'limit':1}).json()
    assert page['has_more'] and page['items'][0]['host_id']=='alpha'
    page=results.get('/api/schedules/results', params={'event_id':'schedule:10', 'limit':1, 'offset':1}).json()
    assert not page['has_more'] and page['items'][0]['job_id']=='patch-beta'
    assert page['items'][0]['state']=='failed' and 'lock' in page['items'][0]['detail']
    assert page['items'][0]['revision']==1
    assert 'payload' not in page['items'][0] and 'secret' not in str(page)
    with Session() as s:
        s.get(sched.PatchRun, 'blocked').job_id='patch-beta';s.commit()
        item=sched.event_results(s,'schedule:10','alpha')['items'][0]
        assert item['job_id']=='' and item['state']=='blocked'
    for params in ({'limit':51}, {'offset':-1}, {'event_id':'schedule:nan'}):
        assert results.get('/api/schedules/results', params={'event_id':'schedule:10', **params}).status_code==400


def test_server_results_cannot_expose_another_server_and_legacy_has_no_invented_cause(results):
    with Session() as s:
        s.get(User,'admin').role='viewer';s.commit()
    assert results.get('/api/schedules/results', params={'event_id':'schedule:10'}).status_code==403
    page=results.get('/api/schedules/results', params={'event_id':'schedule:10','host_id':'alpha'})
    assert page.status_code==200 and [i['host_id'] for i in page.json()['items']]==['alpha']
    assert results.get('/api/schedules/results', params={'event_id':'refresh','host_id':'beta'}).json()['items']==[]
    legacy=results.get('/api/schedules/results', params={'event_id':'legacy','host_id':'alpha'}).json()['items'][0]
    assert legacy['detail']=='Reason was not recorded for this run.' and not legacy['job_id']
    assert results.get('/api/schedules/results', params={'event_id':'legacy','host_id':'absent'}).status_code==404


def test_failed_refresh_records_specific_cause_and_history_reuses_live_diagnostics(results):
    with Session() as s:
        schedule=s.get(sched.PatchSchedule,'schedule')
        schedule.policy=sched.ScheduleInput(name='Daily', enabled=True, approved=True).model_dump(exclude={'revision','approved'})
        run=s.get(sched.PatchRun,'refresh');run.state='refreshing'
        sched.advance(s,run,15)
        assert run.state=='failed' and 'Repository signature expired' in run.detail
        s.commit()
    rows=results.get('/api/schedules').json()['runs']
    assert next(r for r in rows if r['id']=='late-job')['detail']=='Package manager could not acquire the lock'


def test_reason_previews_are_bounded_without_losing_counts_or_results(results):
    with Session() as s:
        for n in range(100):
            s.add(sched.PatchRun(id=f'extra-{n:03}',schedule_id='schedule',revision=1,host_id='alpha',trigger='regular',
                                due=10,expires=90,state='failed',detail=str(n)+'x'*990))
        s.commit()
        event=next(e for e in sched.calendar(s,1,100) if e['trigger']=='regular')
        assert len(event['reasons'])==3 and event['states']['failed']==101
        items=sched.event_results(s,'schedule:10',limit=50)
        assert len(items['items'])==50 and items['has_more']
        assert all(len(i['detail'])<=1000 for i in items['items'])


def test_failed_repository_check_without_output_reports_a_gap(results):
    with Session() as s:
        s.get(Job, 'refresh-alpha').output='';s.commit()
        item=sched.event_results(s, 'refresh')['items'][0]
        assert item['detail']=='No diagnostic output was recorded for the repository check.'
        assert item['refresh_id']=='refresh-alpha'


@pytest.mark.parametrize('output', ['Short recorded cause', 'é'*600, '界'*1100, 'prefix'+'tail'*400])
def test_diagnostic_tail_retains_short_and_multibyte_output_on_each_database(results, output):
    # SQLite clamps SUBSTR(text,-1000), but MySQL returns empty for short text.
    # Using byte LENGTH for a positive offset would also lose multibyte causes.
    with Session() as s:
        s.get(Job, 'patch-beta').output=output;s.commit()
        item=sched.event_results(s, 'schedule:10', 'beta')['items'][0]
        assert item['detail']==output[-1000:]
