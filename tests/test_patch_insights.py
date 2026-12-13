import time
from sqlalchemy import select
from app import patch_insights as insights, scheduling, notifications
from app.db import Session, Host, Job, Package, Setting
from test_operations import login_as


def seed(s,now):
    s.add(Host(id='x',name='Server',address='192.0.2.3',fingerprint='fp',state='online',
               last_seen=now,last_repo=now,inventory={'os':'Ubuntu'}))
    for i,priority,age in ((1,'critical',2),(2,'high',8),(3,'high',1),(4,'critical',0)):
        s.add(Package(id=str(i),host_id='x',name=str(i),installed='1',candidate='2',
                      priority=priority,available_since=now-age*86400 if age else 0))
    s.commit()


def test_snapshot_trend_and_estimate(admin):
    now=time.time()
    with Session() as s:
        seed(s,now)
        s.add(Setting(key='window:x',value={'windows':[{'days':list(range(7)),'start':0,'end':1440}]}))
        s.commit()
    insights.sample(now-86400,0.012)
    insights.sample(now,0.01)
    insights.record_patch('x',100000,{},True)
    insights.record_patch('x',90000,{},True)
    response=admin.get('/api/schedules/insights').json()
    row=response['rows'][0]
    assert row['seconds']==95000 and row['overrun'] and row['recovery_score']==25
    assert (row['critical'],row['high'],row['unknown'])==(1,1,1)
    assert response["trend"][-1]["servers"]["unknown"]==1
    assert len(response['trend'])==2 and response['scheduler_ms']==10
    assert admin.get('/api/schedules/insights?offset=-1').status_code==400


def test_preview_admin_only(client):
    login_as(client,'reader','viewer')
    assert client.get('/api/schedules/missing/eligibility?host_id=x&revision=1').status_code==403
    assert client.get('/api/schedules/insights').status_code==403
    assert client.post('/api/schedules/preview',json={'name':'P'}).status_code==403


def test_conflicts_do_not_change_schedule(admin):
    now=time.time()
    body=dict(name='A',frequency='daily',enabled=True,approved=True)
    with Session() as s:
        seed(s,now)
        s.add(Job(id='j',action='patch',host_id='x'))
        s.add(Setting(key='freeze:global',value={'freezes':[{'reason':'Payroll','start':now,'end':now+200000,'owner':'admin'}]}))
        s.commit()
    saved=admin.post('/api/schedules',json=body).json()
    assert len(admin.post('/api/schedules/preview',json=body).json()['warnings'])==3
    assert len(admin.post('/api/schedules/preview?exclude='+saved['id'],json=body).json()['warnings'])==2
    assert len(admin.get('/api/schedules').json()['schedules'])==1


def test_expiry_publishes_once(admin):
    now=time.time()
    with Session() as s:
        seed(s,now)
        policy=scheduling.ScheduleInput(name='A',enabled=True,approved=True).model_dump()
        s.add(scheduling.PatchSchedule(id='p',policy=policy,updated=now))
        s.add(scheduling.PatchRun(id='miss',host_id='x',schedule_id='p',trigger='critical',
                                  revision=1,due=now-901,expires=now-1,detail='Offline'))
        s.commit()
    scheduling.tick(now)
    scheduling.tick(now+10)
    with Session() as s:
        row=s.scalars(select(notifications.NotificationEvent).where(
            notifications.NotificationEvent.kind=='missed-window')).one()
        assert row.host_id=='x' and row.revision==1 and row.minimum_role=='admin'


def test_paused_plan_is_not_an_install_estimate_blocker(admin):
    from app.install_times import Planner
    now=time.time()
    with Session() as s:
        seed(s,now)
        s.add(Job(id='ai',host_id='x',action='startup-plan'))
        s.merge(Setting(key='config',value={'ai_integration_paused':True}))
        s.commit()
        assert not Planner(s,s.get(Host,'x'),now)._busy()


def test_duplicate_regular_windows_and_frozen_windows(admin):
    now=time.time()
    with Session() as s:
        seed(s,now)
        s.add(Setting(key='window:x',value={'windows':[{'days':[1],'start':60,'end':90}]}))
        s.commit()
        p=scheduling.ScheduleInput(name='A',frequency='daily',minute=300,window_minutes=60)
        result=insights.conflicts(s,p.model_dump(),now=now)
        assert any('maintenance' in line for line in result['warnings'])


def test_page_boundaries(admin):
    with Session() as s:
        s.add_all(Host(id=str(i),name=str(i),address='192.0.2.1',fingerprint='') for i in range(51))
        s.commit()
    first=admin.get('/api/schedules/insights').json()
    last=admin.get('/api/schedules/insights?offset=50').json()
    assert first['more'] and len(first['rows'])==50 and len(last['rows'])==1 and not last['more']
    assert len({r['id'] for r in first['rows']+last['rows']})==51


def test_schedule_gate_scope_revision_and_selection(admin):
    from app import patch_deferral_store as store
    now = time.time()
    with Session() as s:
        seed(s, now)
        s.add(Host(id='y', name='Other', address='192.0.2.4', fingerprint=''))
        s.get(Package, '1').held = True
        rows, _ = store.create([], '2', None, ['x'], 'ops', 'Testing', now-1, now+600)
        store.save(s, rows, True)
        s.commit()
    saved = admin.post('/api/schedules', json=dict(name='Check', all_hosts=False, host_ids=['x'])).json()
    url = '/api/schedules/'+saved['id']+'/eligibility'
    assert admin.get(url+'?host_id=x&revision=2').status_code == 409
    assert admin.get(url+'?host_id=y&revision=1').status_code == 404
    result = admin.get(url+'?host_id=x&revision=1').json()
    assert not result['enabled'] and not result['authorizes_dispatch']
    assert result['held_count'] == result['deferred_count'] == 1
    assert len(result['triggers']) == 1 and result['triggers'][0]['selected_count'] == 2
    with Session() as s:
        assert not s.scalar(select(Job.id))


def test_preview_respects_holiday_window_and_response_hold(admin):
    import datetime as dt
    from app import freezes
    now = dt.datetime(2026, 1, 1, 1, tzinfo=dt.timezone.utc).timestamp()
    policy = scheduling.ScheduleInput(name='A', frequency='daily', minute=120, window_minutes=60,
                                     critical={'enabled': True, 'bypass_window': True, 'after_minutes': 0}).model_dump()
    schedule = scheduling.PatchSchedule(policy=policy, revision=1, updated=now-1)
    with Session() as s:
        seed(s, now)
        host = s.get(Host, 'x')
        s.add(Setting(key='window:x', value={'windows':[{'days':list(range(7)), 'start':150, 'end':180}]}))
        holidays = freezes.clean_holidays([dict(month=1, day=1, timezone='UTC', reason='New year')], 'ops')
        s.add(Setting(key=freezes.HOLIDAY_KEY, value={'holidays': holidays}))
        s.commit()
        assert any('New year' in w for w in insights.conflicts(s, policy, now=now)['warnings'])
        result = insights.gate_preview(s, schedule, host, now)
        regular, urgent = result['triggers']
        assert regular['blocking_rules'] == ['freeze', 'window']
        assert urgent['blocking_rules'] == ['freeze']
        assert urgent['next_eligible_at'] == now+23*3600
        assert result['next_regular_window'] == now+86400+5400
        s.add(Job(id='hold', action='patch', state='recovery_required', host_id='x'))
        s.commit()
        result = insights.gate_preview(s, schedule, host, now)
        assert result['next_regular_window'] is None
        assert all(t['blocking_rule'] == 'response_hold' for t in result['triggers'])
