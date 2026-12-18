from sqlalchemy import select

from app import notifications, schedule_settings, scheduling
from app.db import Host, Session, Setting


def test_schedule_settings_alert(admin):
    with Session() as s:
        for name in ('api', 'database', 'disabled', 'removed', 'outside'):
            s.add(Host(id=name, name=name, address='192.0.2.1', fingerprint='',
                       enabled=name != 'disabled', deleted_at=int(name == 'removed')))
            s.add(Setting(key='recovery:'+name, value={'reboot': True}))
        s.add(Setting(key='window:database', value={'windows': [
            {'days': list(range(7)), 'start': 600, 'end': 660}]}))
        s.commit()
    body = {'name': 'Nightly', 'enabled': True, 'approved': True, 'frequency': 'daily',
                'all_hosts': False, 'host_ids': ['api', 'database', 'disabled']}
    saved = admin.post('/api/schedules', json=body).json()
    data = admin.get('/api/schedules').json()
    conflicts = data['settings_conflicts'][saved['id']]
    assert [item['host_id'] for item in conflicts] == ['api', 'database']
    assert 'reboot' in conflicts[0]['reason']
    assert 'maintenance' in conflicts[1]['reason']
    with Session() as s:
        assert not s.scalar(select(notifications.NotificationEvent))


def test_admin_notification_lifecycle_without_page_visit(admin):
    with Session() as s:
        s.add(Host(id='db', name='Database', address='192.0.2.1', fingerprint=''))
        s.commit()
    body = {'name': 'Weekly', 'enabled': True, 'approved': True, 'recovery': {'rollback': True}}
    saved = admin.post('/api/schedules', json=body).json()
    schedule_settings.tick()
    schedule_settings.tick()
    with Session() as s:
        event = s.scalars(select(notifications.NotificationEvent)).one()
        assert event.revision == 1 and event.minimum_role == 'admin'
        notice, = notifications.list_for_user(s, 'admin', lifecycle='active')
        assert notice['deep_link'] == '#schedules'
        assert 'Weekly' in notice['reason'] and 'Database' in notice['reason']
        assert 'rollback' in notice['reason']
        s.add(Setting(key='recovery:db', value={'rollback': True}))
        s.commit()
    schedule_settings.tick()
    schedule_settings.tick()
    assert not admin.get('/api/schedules').json()['settings_conflicts']
    with Session() as s:
        resolved, = notifications.list_for_user(s, 'admin', lifecycle='resolved')
        assert resolved['revision'] == 2
        s.add(Host(id='new', name='New server', address='192.0.2.2', fingerprint=''))
        s.commit()
    schedule_settings.tick()
    with Session() as s:
        reopened, = notifications.list_for_user(s, 'admin', lifecycle='active')
        assert reopened['revision'] == 3 and 'New server' in reopened['reason']
        row = s.get(scheduling.PatchSchedule, saved['id'])
        row.policy = {**row.policy, 'enabled': False}
        s.commit()
    schedule_settings.tick()
    with Session() as s:
        assert not notifications.list_for_user(s, 'admin', lifecycle='active')
    assert not admin.get('/api/schedules').json()['settings_conflicts']


def test_window_only_conflict_and_partial_overlap(admin):
    with Session() as s:
        for name, start in [('closed', 240), ('overlap', 239)]:
            s.add(Host(id=name, name=name, address='192.0.2.1', fingerprint=''))
            s.add(Setting(key='window:'+name, value={'windows': [
                {'days': list(range(7)), 'start': start, 'end': 300}]}))
        s.commit()
    saved = admin.post('/api/schedules', json={
        'name': 'Daily', 'enabled': True, 'approved': True, 'frequency': 'daily',
        'minute': 120, 'window_minutes': 120}).json()
    schedule_settings.tick()
    items = admin.get('/api/schedules').json()['settings_conflicts'][saved['id']]
    assert [item['host_id'] for item in items] == ['closed']
    with Session() as s:
        notice, = notifications.list_for_user(s, 'admin', lifecycle='active')
        assert 'maintenance' in notice['reason']
        s.delete(s.get(scheduling.PatchSchedule, saved['id']))
        s.commit()
    schedule_settings.tick()
    with Session() as s:
        assert not notifications.list_for_user(s, 'admin', lifecycle='active')
