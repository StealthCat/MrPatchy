from app.db import Behavior, Host, Session
from app.identity import User


def test_fleet_triage_queue_filters_before_pagination_and_limits_projection(admin):
    with Session() as s:
        s.add_all([Host(id=host, name=host, address='192.0.2.10', fingerprint='test', **state)
                   for host,state in [('a',{}),('b',{}),('disabled',{'enabled':False}),
                                      ('deleted',{'enabled':False,'deleted_at':1})]])
        rows=[
            ('pending','a','pending',False,4),('failed','b','error',False,3),
            ('high','b','high',False,2),('medium','b','medium',False,1),
            ('unknown','a','unknown',False,1),('low','a','low',False,9),
            ('approved','a','high',True,9),('disabled','disabled','pending',False,9),
            ('deleted','deleted','pending',False,9),('orphan','orphan','pending',False,9),
        ]
        s.add_all([Behavior(id=row,host_id=host,verdict=verdict,approved=approved,last_seen=seen,
                            evidence={'executable':'/usr/bin/fixture','raw':'detail only'},
                            analysis='private queue detail')
                   for row,host,verdict,approved,seen in rows])
        s.commit()

    def queue(filter='open', **page):
        response=admin.get('/api/investigations',params={'queue':filter,**page})
        assert response.status_code==200,response.text
        return response.json()

    first=queue(limit=2)
    assert [row['id'] for row in first]==['pending','failed']
    assert set(first[0])=={'id','host_id','executable','verdict','last_seen','retry_state','next_at'}
    assert [row['id'] for row in queue(offset=2,limit=2)]==['high','medium']
    assert [row['id'] for row in queue(offset=4,limit=2)]==['unknown']
    assert [row['id'] for row in queue('pending')]==['pending']
    assert [row['id'] for row in queue('failed')]==['failed']
    assert [row['id'] for row in queue('review')]==['high','medium','unknown']
    assert queue('pending',host_id='b')==[]
    assert admin.get('/api/investigations?queue=invalid').status_code==400
    assert admin.get('/api/investigations?queue=open&cached=true').status_code==400
    assert admin.get('/api/investigations?queue=open&id=pending&host_id=a').status_code==400

    with Session() as s:
        s.get(User,'admin').role='viewer'
        s.commit()
    assert queue(limit=2)==first
    assert admin.get('/api/investigations?queue=open&host_id=deleted').status_code==403
    assert admin.put('/api/investigations/high',json={'approved':True,'expected_revision':'a'*64}).status_code==403
    exact=admin.get('/api/investigations?host_id=b&id=high&limit=1').json()
    assert [row['id'] for row in exact]==['high']
    assert 'evidence' in exact[0]
