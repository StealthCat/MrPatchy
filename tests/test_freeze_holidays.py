"""Annually recurring holiday change freezes (#2328, part of #340)."""
import datetime as dt
import json
from types import SimpleNamespace

import pytest

from app import freezes, scheduling as sched, operations
from app.db import Session, Job, Setting


def at(text): return dt.datetime.fromisoformat(text).timestamp()


def store_holidays(rows):
    with Session() as s:
        s.merge(Setting(key=freezes.HOLIDAY_KEY,value={'holidays':rows}));s.commit()


def holiday(**extra):
    return {'month':12,'day':24,'days':3,'timezone':'America/New_York','reason':'Winter holidays','owner':'alice',**extra}


def test_clean_validates_fields_and_defaults_to_one_day():
    row=freezes.clean_holidays([{'month':7,'day':4,'timezone':'America/Chicago','reason':' Independence Day '}],'alice')[0]
    assert row=={'month':7,'day':4,'days':1,'timezone':'America/Chicago','reason':'Independence Day','owner':'alice'}
    ok={'month':12,'day':24,'days':3,'timezone':'Europe/Berlin','reason':'r'}
    for bad in ({**ok,'month':13},{**ok,'day':0},{**ok,'month':2,'day':29},{**ok,'month':4,'day':31},{**ok,'days':0},{**ok,'days':32},
                {**ok,'days':True},{**ok,'month':'12'},{**ok,'timezone':'Mars/Olympus'},{**ok,'timezone':'../etc/passwd'},{**ok,'timezone':''},
                {**ok,'reason':'  '},{**ok,'reason':'x'*201},{**ok,'extra':1},{'month':1,'day':1,'reason':'r'}):
        with pytest.raises(ValueError): freezes.clean_holidays([bad],'alice')
    with pytest.raises(ValueError): freezes.clean_holidays([ok]*51,'alice')


def test_occurrence_uses_local_midnights_in_the_entry_timezone():
    start,end=freezes.occurrence(holiday(),2026)
    assert start==at('2026-12-24T00:00:00-05:00') and end==at('2026-12-27T00:00:00-05:00')
    tokyo=freezes.occurrence(holiday(timezone='Asia/Tokyo',days=1),2026)
    assert tokyo==(at('2026-12-24T00:00:00+09:00'),at('2026-12-25T00:00:00+09:00'))


def test_dst_transitions_keep_whole_local_days():
    # US spring-forward (2027-03-14) inside the occurrence: the freeze is 71 real hours, not 72.
    start,end=freezes.occurrence(holiday(month=3,day=13,days=3),2027)
    assert start==at('2027-03-13T00:00:00-05:00') and end==at('2027-03-16T00:00:00-04:00') and end-start==71*3600
    # Santiago skips local midnight on 2026-09-06 (00:00 -> 01:00): the occurrence starts at the first instant of that day,
    # not an hour early on the previous day, and an occurrence ending that day ends at the same instant.
    start,_=freezes.occurrence(holiday(month=9,day=6,days=1,timezone='America/Santiago'),2026)
    assert start==at('2026-09-06T01:00:00-03:00')
    assert freezes.occurrence(holiday(month=9,day=5,days=1,timezone='America/Santiago'),2026)[1]==start
    # Havana falls back from 01:00 onto midnight on 2026-11-01, so midnight happens twice: the day starts at the first.
    start,_=freezes.occurrence(holiday(month=11,day=1,days=1,timezone='America/Havana'),2026)
    assert start==at('2026-11-01T00:00:00-04:00')
    _,end=freezes.occurrence(holiday(month=10,day=31,days=1,timezone='America/Havana'),2026)
    assert end==at('2026-11-01T00:00:00-04:00')


def test_holiday_blocks_dispatch_including_urgent_and_manual(admin,monkeypatch):
    policy={'critical':{'bypass_window':True,'after_minutes':0}}
    inside,outside=at('2026-12-25T12:00:00-05:00'),at('2026-12-27T00:00:00-05:00')
    with Session() as s:
        s.add(Job(id='hjob',host_id='h',action='patch',payload={},state='queued'));s.commit()
    store_holidays([holiday()])
    with Session() as s:
        assert freezes.blocked(s,inside) and freezes.blocked(s,inside,'h')
        assert not freezes.blocked(s,outside) and not freezes.blocked(s,at('2026-12-23T23:59:59-05:00'))
        assert not sched.allow_window(s,'h',policy,'critical',inside)
        assert sched.allow_window(s,'h',policy,'critical',outside)
        assert freezes.host_blocked(freezes.in_force(s,inside),'any-server')
        # It recurs: the same dates next year block too.
        assert freezes.blocked(s,at('2027-12-25T12:00:00-05:00'))
        active=freezes.active(s,inside,'h')
        assert len(active)==1 and active[0]['holiday'] is True and active[0]['reason']=='Winter holidays'
    # Check dispatch against this same holiday even when CI itself runs during the freeze.
    monkeypatch.setattr(operations,'time',SimpleNamespace(time=lambda:inside))
    with Session() as s:
        assert not operations.eligible(s,s.get(Job,'hjob'))
    monkeypatch.setattr(operations,'time',SimpleNamespace(time=lambda:outside))
    with Session() as s:
        assert operations.eligible(s,s.get(Job,'hjob'))
    store_holidays([holiday(month=12,day=1,days=31,timezone='UTC')])
    with Session() as s:
        assert not operations.eligible(s,s.get(Job,'hjob'))


def test_new_year_spanning_holiday_chains_with_adjacent_absolute_freeze(admin):
    store_holidays([holiday(month=12,day=31,days=2,timezone='UTC',reason='New Year')])
    with Session() as s:
        s.merge(Setting(key=freezes.KEY,value={'freezes':[{'start':at('2027-01-02T00:00:00+00:00'),'end':at('2027-01-02T06:00:00+00:00'),'reason':'Close','owner':'x'}]}));s.commit()
    with Session() as s:
        assert freezes.blocked(s,at('2027-01-01T12:00:00+00:00'))
        assert freezes.clear_at(s,at('2026-12-31T08:00:00+00:00'))==at('2027-01-02T06:00:00+00:00')
        # Evaluated from early January, last year's occurrence is still the one in force.
        assert freezes.clear_at(s,at('2027-01-01T00:30:00+00:00'),'h')==at('2027-01-02T06:00:00+00:00')
        assert freezes.clear_at(s,at('2027-01-03T00:00:00+00:00')) is None


def test_malformed_calendar_blocks_dispatch_everywhere(admin):
    with Session() as s:
        s.merge(Setting(key=freezes.HOLIDAY_KEY,value={'holidays':[{'month':2,'day':30}]}));s.commit()
    with Session() as s:
        assert freezes.in_force(s) is None and freezes.blocked(s) and freezes.blocked(s,host_id='h')
    body=admin.get('/api/operations/freezes/holidays').json()
    assert body['policy_valid'] is False and 'malformed' in body['error']
    view=admin.get('/api/operations/freezes').json()
    assert view['policy_valid'] is False and view['blocked'] is True
    assert admin.get('/api/operations/nope/freeze').status_code==404


def test_api_roundtrip_revision_audit_and_status(admin):
    first=admin.get('/api/operations/freezes/holidays').json()
    assert first['holidays']==[] and first['policy_valid'] is True and first['revision']==''
    assert admin.put('/api/operations/freezes/holidays',json={'holidays':[{'month':2,'day':29,'timezone':'UTC','reason':'r'}]}).status_code==400
    assert admin.put('/api/operations/freezes/holidays',json={'holidays':[],'extra':1}).status_code==422
    today=dt.datetime.now(dt.timezone.utc)
    entry={'month':today.month,'day':min(today.day,28),'days':31,'timezone':'UTC','reason':'Peak season'}
    saved=admin.put('/api/operations/freezes/holidays',json={'holidays':[entry]})
    assert saved.status_code==200
    body=saved.json()
    assert body['revision'] and body['holidays'][0]['owner']=='admin' and body['holidays'][0]['next_end']>body['holidays'][0]['next_start']
    assert body['active'] is True and body['holidays'][0]['active'] is True
    view=admin.get('/api/operations/freezes').json()
    assert view['blocked'] is True and any(row.get('holiday') for row in view['active'])
    assert view['freezes']==[]  # absolute freezes keep their own stored list
    with Session() as s:
        assert s.get(Setting,freezes.KEY) is None
    stale=admin.put('/api/operations/freezes/holidays',json={'expected_revision':'','holidays':[]})
    assert stale.status_code==409
    cleared=admin.put('/api/operations/freezes/holidays',json={'expected_revision':body['revision'],'holidays':[]})
    assert cleared.status_code==200 and cleared.json()['holidays']==[] and cleared.json()['active'] is False
    entries=[a for a in admin.get('/api/audit').json() if a['action']=='change freeze holidays']
    assert len(entries)==2
    detail=json.loads(entries[0]['detail'] if 'detail' in entries[0] else entries[0]['details'])
    assert detail['actor']=='admin' and {'before','after','previous_revision'}<=set(detail)


def test_next_occurrence_previews_the_coming_year_after_this_one_ends():
    row=holiday(timezone='UTC',days=1)
    assert freezes.next_occurrence(row,at('2026-12-24T12:00:00+00:00'))==(at('2026-12-24T00:00:00+00:00'),at('2026-12-25T00:00:00+00:00'))
    assert freezes.next_occurrence(row,at('2026-12-25T00:00:00+00:00'))==(at('2027-12-24T00:00:00+00:00'),at('2027-12-25T00:00:00+00:00'))


@pytest.mark.parametrize('role',['viewer','operator'])
def test_holiday_calendar_requires_administrator(admin,role):
    assert admin.put('/api/users',json={'username':'holiday-user','role':role,'password':'holiday-test-password-long'}).status_code==200
    admin.post('/api/logout')
    assert admin.post('/api/login',json={'username':'holiday-user','password':'holiday-test-password-long'}).status_code==200
    assert admin.get('/api/operations/freezes/holidays').status_code==403
    assert admin.put('/api/operations/freezes/holidays',json={'holidays':[]}).status_code==403


def test_scoped_holiday_cannot_expand_when_members_leave(admin):
    from app.db import Host
    from test_patch_deferral_store import add_hosts
    add_hosts('one', 'two', 'other')
    path = '/api/operations/freezes/holidays'
    today = dt.datetime.now(dt.timezone.utc)
    row = dict(month=today.month, day=min(today.day, 28), days=31, timezone='UTC', reason='Close')
    for invalid in ([], ['missing'], None, [1], ['one']*501):
        assert admin.put(path, json={'holidays':[dict(row, server_ids=invalid)]}).status_code == 400
    body = admin.put(path, json={'holidays':[dict(row, server_ids=['two','one'])]}).json()
    assert body['holidays'][0]['server_ids'] == ['one','two']
    view = admin.get('/api/operations/freezes').json()
    assert not view['blocked'] and view['scoped_active'] == 1
    with Session() as s:
        assert freezes.blocked(s, host_id='one') and not freezes.blocked(s, host_id='other')
        s.get(Host,'one').deleted_at = 1
        s.commit()
    assert admin.get(path).json()['holidays'][0]['server_ids'] == ['two']
    with Session() as s:
        s.get(Host,'two').deleted_at = 1
        s.commit()
    ended = admin.get(path).json()
    assert ended['holidays'] == [] and len(ended['ended_by_scope']) == 1
    assert not admin.get('/api/operations/freezes').json()['active']
    with Session() as s:
        assert not freezes.blocked(s, host_id='other')
        s.merge(Setting(key=freezes.HOLIDAY_KEY, value={'holidays':[holiday(server_ids=[])]}))
        s.commit()
        assert freezes.in_force(s) is None
