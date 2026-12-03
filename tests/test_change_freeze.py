import datetime as dt
import time
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from app import freezes, scheduling as sched, operations
from app.db import Session, Job, Setting, Audit
from sqlalchemy import select


def stamp(text): return dt.datetime.fromisoformat(text).timestamp()


def store(rows):
    with Session() as s:
        s.merge(Setting(key=freezes.KEY,value={'freezes':rows}));s.commit()


def test_clean_requires_offsets_order_and_reason():
    ok={'start':'2026-12-24T18:00:00-05:00','end':'2026-12-26T06:00:00-05:00','reason':' Holiday freeze '}
    row=freezes.clean([ok],'alice')[0]
    assert row['start']==stamp('2026-12-24T23:00:00+00:00') and row['reason']=='Holiday freeze' and row['owner']=='alice'
    for bad in ({**ok,'start':'2026-12-24T18:00:00'},{**ok,'end':ok['start']},{**ok,'reason':'  '},{**ok,'extra':1},{'start':ok['start']},{**ok,'start':'nope'}):
        with pytest.raises(ValueError): freezes.clean([bad],'alice')
    with pytest.raises(ValueError): freezes.clean([ok]*51,'alice')


def test_boundaries_and_overlap_chain(admin):
    store([{'start':100,'end':200,'reason':'a','owner':'x'},{'start':150,'end':300,'reason':'b','owner':'x'}])
    with Session() as s:
        assert not freezes.blocked(s,99.9) and freezes.blocked(s,100) and freezes.blocked(s,299.9) and not freezes.blocked(s,300)
        assert freezes.clear_at(s,120)==300 and freezes.clear_at(s,300) is None


def test_freeze_blocks_urgent_bypass_and_manual_jobs(admin):
    now=time.time()
    policy={'critical':{'bypass_window':True,'after_minutes':0}}
    with Session() as s:
        assert sched.allow_window(s,'h',policy,'critical',now)
        job=Job(id='job1',host_id='h',action='patch',payload={},state='queued');s.add(job);s.commit()
        assert operations.eligible(s,job)
    store([{'start':now-60,'end':now+3600,'reason':'freeze','owner':'x'}])
    with Session() as s:
        assert not sched.allow_window(s,'h',policy,'critical',now)
        assert not operations.eligible(s,s.get(Job,'job1'))
    store([{'start':now-7200,'end':now-3600,'reason':'expired','owner':'x'}])
    with Session() as s:
        assert sched.allow_window(s,'h',policy,'critical',now) and operations.eligible(s,s.get(Job,'job1'))


def test_api_roundtrip_audit_and_validation(admin):
    now=time.time()
    start=dt.datetime.fromtimestamp(now-60,dt.timezone.utc).isoformat()
    end=dt.datetime.fromtimestamp(now+3600,dt.timezone.utc).isoformat()
    assert admin.put('/api/operations/freezes',json={'freezes':[{'start':start,'end':'2026-01-01T00:00:00'}]}).status_code==400
    result=admin.put('/api/operations/freezes',json={'freezes':[{'start':start,'end':end,'reason':'Quarter close'}]})
    assert result.status_code==200
    body=admin.get('/api/operations/freezes').json()
    assert len(body['active'])==1 and body['clear_at']==pytest.approx(now+3600,abs=2) and body['freezes'][0]['owner']
    assert 'blocks' in body['precedence']
    assert any(a['action']=='change freezes' for a in admin.get('/api/audit').json())


def test_concurrent_freeze_edits_require_current_revision_and_keep_audit(admin):
    before=admin.get('/api/operations/freezes').json()
    revision=before.get('revision','')
    start=dt.datetime.now(dt.timezone.utc);end=start+dt.timedelta(hours=1)
    def save(index):
        return admin.put('/api/operations/freezes',json={'expected_revision':revision,
            'freezes':[{'start':start.isoformat(),'end':end.isoformat(),'reason':'Freeze '+str(index)}]})
    with ThreadPoolExecutor(max_workers=2) as pool:responses=list(pool.map(save,range(2)))
    assert sorted(response.status_code for response in responses)==[200,409]
    body=admin.get('/api/operations/freezes').json()
    assert body['revision']!=revision and len(body['freezes'])==1
    with Session() as s:
        rows=list(s.scalars(select(Audit).where(Audit.action=='change freezes')))
        assert len(rows)==1
        change=json.loads(rows[0].detail)
        assert change['before']==[] and change['after']==body['freezes']


def test_malformed_retained_freeze_policy_blocks_dispatch_and_reports_unknown(admin):
    now=time.time();store([{'start':None,'end':now+3600,'reason':'malformed','owner':'x'}])
    with Session() as s:assert freezes.blocked(s,now) is True
    response=admin.get('/api/operations/freezes')
    assert response.status_code==200 and response.json()['blocked'] is True
    assert response.json()['policy_valid'] is False


# ---- Server-scoped freezes (#1947) ----

from app.db import Host


def add_hosts(*ids, deleted=()):
    with Session() as s:
        for host_id in ids:
            s.add(Host(id=host_id,name='srv-'+host_id,address='192.0.2.1',fingerprint='',state='online',
                       deleted_at=time.time() if host_id in deleted else 0))
        s.commit()


def iso(epoch): return dt.datetime.fromtimestamp(epoch,dt.timezone.utc).isoformat()


def test_clean_accepts_scope_and_keeps_fleet_rows_unchanged():
    base={'start':'2026-12-24T18:00:00-05:00','end':'2026-12-26T06:00:00-05:00','reason':'r'}
    fleet=freezes.clean([base,{**base,'server_ids':[]}],'alice')
    assert all('server_ids' not in row for row in fleet)
    scoped=freezes.clean([{**base,'server_ids':['b','a','a']}],'alice',{'a','b'})[0]
    assert scoped['server_ids']==['a','b']
    for bad,live in (({**base,'server_ids':['a','gone']},{'a'}),({**base,'server_ids':['a']},None),
                     ({**base,'server_ids':'a'},{'a'}),({**base,'server_ids':[7]},{'a'}),({**base,'server_ids':['']},{'a'})):
        with pytest.raises(ValueError): freezes.clean([bad],'alice',live)


def test_overlapping_fleet_and_server_freezes_block_only_servers_in_scope(admin):
    now=time.time()
    policy={'critical':{'bypass_window':True,'after_minutes':0}}
    store([{'start':now-60,'end':now+600,'reason':'db1','owner':'x','server_ids':['db1']},
           {'start':now+300,'end':now+900,'reason':'fleet','owner':'x'},
           {'start':now+800,'end':now+1200,'reason':'db1 again','owner':'x','server_ids':['db1','db2']}])
    with Session() as s:
        assert not sched.allow_window(s,'db1',policy,'critical',now)
        assert sched.allow_window(s,'web1',policy,'critical',now)
        assert not sched.allow_window(s,'web1',policy,'critical',now+400)  # fleet freeze overlaps
        assert not sched.allow_window(s,'db2',policy,'critical',now+1000) and sched.allow_window(s,'web1',policy,'critical',now+1000)
        assert sched.allow_window(s,'db1',policy,'critical',now+1300)  # all expired
        # Shared per-tick cache answers per host from one policy read.
        cache={}
        assert not sched.allow_window(s,'db1',policy,'critical',now,cache)
        assert sched.allow_window(s,'web1',policy,'critical',now,cache)
        assert freezes.clear_at(s,now,'db1')==pytest.approx(now+1200)
        assert freezes.clear_at(s,now,'web1') is None and freezes.clear_at(s,now) is None
        assert freezes.clear_at(s,now+350,'web1')==pytest.approx(now+900)
        assert not freezes.blocked(s,now) and freezes.blocked(s,now,'db1')


def test_queued_jobs_recheck_scope_at_dispatch_and_resume_after_expiry(admin):
    now=time.time()
    with Session() as s:
        for job_id,host,action in (('q1','db1','patch'),('q2','web1','patch'),('q3','db1','repair'),('q4','db1','release-upgrade'),('q5','db1','refresh')):
            s.add(Job(id=job_id,host_id=host,action=action,payload={},state='queued'))
        s.commit()
    store([{'start':now-60,'end':now+3600,'reason':'db only','owner':'x','server_ids':['db1']}])
    with Session() as s:
        cache={}
        assert [operations.eligible(s,s.get(Job,j),cache) for j in ('q1','q2','q3','q4','q5')]==[False,True,False,False,True]
        assert [operations.eligible(s,s.get(Job,j)) for j in ('q1','q2')]==[False,True]
    store([{'start':now-7200,'end':now-3600,'reason':'expired','owner':'x','server_ids':['db1']}])
    with Session() as s:
        assert operations.eligible(s,s.get(Job,'q1')) and operations.eligible(s,s.get(Job,'q3'),{})


def test_malformed_scope_blocks_every_server(admin):
    now=time.time()
    for scope in ([],'db1',[None],['db1','db1']):
        store([{'start':now-60,'end':now+60,'reason':'bad','owner':'x','server_ids':scope}])
        with Session() as s:
            assert freezes.blocked(s,now,'web1') is True and freezes.host_blocked(freezes.in_force(s,now),'web1')
        assert admin.get('/api/operations/freezes').json()['policy_valid'] is False


def test_api_saves_scope_rejects_unknown_or_deleted_and_reports_host_state(admin):
    add_hosts('db1','web1','old',deleted={'old'})
    now=time.time();start,end=iso(now-60),iso(now+3600)
    revision=admin.get('/api/operations/freezes').json()['revision']
    for ids in (['db1','missing'],['old']):
        r=admin.put('/api/operations/freezes',json={'expected_revision':revision,'freezes':[{'start':start,'end':end,'reason':'r','server_ids':ids}]})
        assert r.status_code==400 and 'Unknown or deleted server' in r.json()['detail']
    r=admin.put('/api/operations/freezes',json={'expected_revision':revision,'freezes':[{'start':start,'end':end,'reason':'DB patch freeze','server_ids':['db1']}]})
    assert r.status_code==200
    body=r.json()
    assert body['blocked'] is False and body['scoped_active']==1 and body['clear_at'] is None
    assert body['freezes'][0]['server_ids']==['db1'] and body['servers']=={'db1':'srv-db1'}
    with Session() as s:
        change=json.loads(s.scalars(select(Audit).where(Audit.action=='change freezes')).all()[-1].detail)
        assert change['after'][0]['server_ids']==['db1']
    host=admin.get('/api/operations/db1/freeze').json()
    assert host['frozen'] is True and host['clear_at']==pytest.approx(now+3600,abs=2) and host['active'][0]['scope']=='server'
    other=admin.get('/api/operations/web1/freeze').json()
    assert other['frozen'] is False and other['clear_at'] is None and other['active']==[]
    assert admin.get('/api/operations/nope/freeze').status_code==404
    # A stale revision is still rejected.
    assert admin.put('/api/operations/freezes',json={'expected_revision':revision,'freezes':[]}).status_code==409


def test_deleted_servers_drop_out_and_an_emptied_scope_ends_without_widening(admin):
    add_hosts('db1','db2','web1')
    now=time.time()
    store([{'start':now-60,'end':now+3600,'reason':'pair','owner':'x','server_ids':['db1','db2']},
           {'start':now-60,'end':now+3600,'reason':'solo','owner':'x','server_ids':['db2']}])
    with Session() as s:
        s.get(Host,'db2').deleted_at=now;s.commit()
    body=admin.get('/api/operations/freezes').json()
    assert [(r['reason'],r['server_ids'],r['removed_servers']) for r in body['freezes']]==[('pair',['db1'],1)]
    assert [(r['reason'],r['server_ids']) for r in body['ended_by_scope']]==[('solo',[])]
    assert body['blocked'] is False and body['scoped_active']==1
    with Session() as s:
        assert freezes.blocked(s,now,'db1') and not freezes.blocked(s,now,'web1') and not freezes.blocked(s,now)
    # Re-saving the view drops the ended freeze rather than turning it fleet-wide.
    r=admin.put('/api/operations/freezes',json={'expected_revision':body['revision'],'freezes':[
        {'start':iso(f['start']),'end':iso(f['end']),'reason':f['reason'],'server_ids':f['server_ids']} for f in body['freezes']]})
    assert r.status_code==200 and len(r.json()['freezes'])==1 and r.json()['ended_by_scope']==[]
    with Session() as s:
        assert not freezes.blocked(s,now,'web1') and freezes.blocked(s,now,'db1')
