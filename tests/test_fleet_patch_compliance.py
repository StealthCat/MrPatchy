"""Fleet patch compliance summary (#1950): bounded aggregation, honest unknowns and drill-down."""
import time
from sqlalchemy import event
from test_operations import login_as
from app import fleet_queries
from app.db import Session, Host, Package, engine

DAY=86400
CRITICAL_HOURS=24


def add_host(name,seen=None,enabled=True,deleted=0,inventory=None):
    observed=time.time() if seen is None else seen
    with Session() as s:
        s.add(Host(id='h-'+name,name=name,address='192.0.2.9',fingerprint='',state='online',last_seen=observed,enabled=enabled,
            deleted_at=deleted,inventory={'os':'Ubuntu 24.04','collected':observed} if inventory is None else inventory));s.commit()
    return 'h-'+name


def add_overdue(host_id,name,days_overdue,priority='critical',candidate='2'):
    """A package whose critical (24 h) deadline passed ``days_overdue`` days ago; negative means not yet due."""
    since=time.time()-CRITICAL_HOURS*3600-days_overdue*DAY
    with Session() as s:
        s.add(Package(id=host_id+':'+name,host_id=host_id,name=name,installed='1',candidate=candidate,priority=priority,available_since=since));s.commit()


def fleet():
    """compliant: c1 (no updates), c2 (pending but not yet due), c3 (current, no candidate).
    overdue: o1 (3 and 12 days), o2 (45 days). unknown: stale (overdue but stale), missing (no
    collected time), future (future contact). Excluded: disabled and deleted overdue servers."""
    c1=add_host('c1');c2=add_host('c2');add_overdue(c2,'curl',-0.5)
    c3=add_host('c3');add_overdue(c3,'bash',20,candidate='')
    o1=add_host('o1');add_overdue(o1,'openssl',3);add_overdue(o1,'zlib',12)
    o2=add_host('o2');add_overdue(o2,'sudo',45)
    stale=add_host('stale',seen=time.time()-30*DAY);add_overdue(stale,'openssl',3)
    add_host('missing',inventory={'os':'Ubuntu'})
    add_host('future',seen=time.time()+DAY)
    off=add_host('off',enabled=False);add_overdue(off,'openssl',3)
    gone=add_host('gone',deleted=5);add_overdue(gone,'openssl',3)
    return c1,o1


def test_summary_groups_never_count_unknown_as_compliant(admin):
    fleet()
    body=admin.get('/api/fleet/patch-compliance').json()
    assert body['definition_version']==fleet_queries.COMPLIANCE_DEFINITION_VERSION and body['as_of']>0
    assert body['denominator']['servers']==8
    counts={g['key']:g['servers'] for g in body['groups']}
    assert counts=={'compliant':3,'overdue':2,'unknown':3}
    assert sum(counts.values())==body['denominator']['servers']
    assert body['freshness']['window_seconds']==2*60*60 and body['freshness']['fresh_after']<=body['as_of']
    buckets={b['key']:(b['packages'],b['servers']) for b in body['overdue_age_buckets']}
    # Only fresh overdue servers contribute; the stale, disabled and deleted overdue packages do not.
    assert buckets=={'0-7':(1,1),'8-30':(1,1),'31+':(1,1)}


def test_every_count_drills_down_to_exactly_the_counted_servers(admin):
    fleet()
    body=admin.get('/api/fleet/patch-compliance').json()
    for item in body['groups']+body['overdue_age_buckets']:
        page=admin.get(item['results']).json()
        assert page['matched_hosts']==item['servers'],item['key']
        assert page['filter']==item['filter']
    names=lambda url:sorted(h['name'] for h in admin.get(url).json()['hosts'])
    assert names('/api/fleet/patch-compliance/servers?group=compliant')==['c1','c2','c3']
    assert names('/api/fleet/patch-compliance/servers?group=unknown')==['future','missing','stale']
    assert names('/api/fleet/patch-compliance/servers?group=overdue&age=8-30')==['o1']
    o1=admin.get('/api/fleet/patch-compliance/servers?group=overdue&age=8-30').json()['hosts'][0]
    assert [p['name'] for p in o1['matching_packages']]==['zlib'] and o1['matching_packages'][0]['overdue'] is True
    overdue=admin.get('/api/fleet/patch-compliance/servers?group=overdue').json()['hosts']
    assert {h['name']:sorted(p['name'] for p in h['matching_packages']) for h in overdue}=={'o1':['openssl','zlib'],'o2':['sudo']}


def test_reported_filter_can_be_saved_as_a_query_with_the_same_result(admin):
    fleet()
    bucket=admin.get('/api/fleet/patch-compliance').json()['overdue_age_buckets'][2]
    saved=admin.post('/api/fleet/queries',json={'name':'Long overdue','filter':bucket['filter']})
    assert saved.status_code==200,saved.text and saved.json()['filter']==bucket['filter']
    result=admin.get('/api/fleet/queries/'+saved.json()['id']+'/results').json()
    assert [h['name'] for h in result['hosts']]==['o2']


def test_filters_without_new_fields_are_stored_unchanged(admin):
    q=admin.post('/api/fleet/queries',json={'name':'Legacy','filter':{'os':'Ubuntu'}}).json()
    assert 'compliance' not in q['filter'] and 'overdue_age' not in q['filter']
    assert admin.post('/api/fleet/queries',json={'name':'Bad','filter':{'compliance':'maybe'}}).status_code==422


def test_bucket_edges_follow_days_since_deadline(admin):
    h=add_host('edges');add_overdue(h,'a',6.9);add_overdue(h,'b',7.1);add_overdue(h,'c',29.9);add_overdue(h,'d',30.1)
    add_overdue(h,'e',-0.1)
    body=admin.get('/api/fleet/patch-compliance').json()
    assert {b['key']:b['packages'] for b in body['overdue_age_buckets']}=={'0-7':1,'8-30':2,'31+':1}


def test_invalid_drilldown_is_rejected(admin):
    for url in ('/api/fleet/patch-compliance/servers?group=all','/api/fleet/patch-compliance/servers?group=compliant&age=0-7',
            '/api/fleet/patch-compliance/servers?group=overdue&age=1-2','/api/fleet/patch-compliance/servers?group=overdue&limit=101'):
        assert admin.get(url).status_code==400,url


def test_all_roles_can_read_summary_and_drilldown(client):
    add_host('seen')
    for role in ('viewer','operator'):
        login_as(client,'user-'+role,role)
        assert client.get('/api/fleet/patch-compliance').json()['denominator']['servers']==1
        assert client.get('/api/fleet/patch-compliance/servers?group=compliant').status_code==200


def test_summary_is_two_aggregate_queries_and_loads_no_rows(admin):
    hosts=[{'id':'h%04d'%i,'name':'h%04d'%i,'address':'192.0.2.9','fingerprint':'','state':'online','last_seen':time.time(),
        'enabled':True,'deleted_at':0,'inventory':{'os':'Ubuntu','collected':time.time()}} for i in range(300)]
    packages=[{'id':'h%04d:p%d'%(i,j),'host_id':'h%04d'%i,'name':'p%d'%j,'installed':'1','candidate':'2','priority':'critical',
        'available_since':time.time()-(j+2)*DAY} for i in range(300) for j in range(20)]
    with Session() as s:
        s.bulk_insert_mappings(Host,hosts);s.bulk_insert_mappings(Package,packages);s.commit()
    statements=[];loaded=[]
    capture=lambda conn,cursor,statement,*a:statements.append(statement)
    load=lambda target,context:loaded.append(target)
    with Session() as s:
        fleet_queries.config(s)
        event.listen(engine,'before_cursor_execute',capture);event.listen(Host,'load',load);event.listen(Package,'load',load)
        try:body=fleet_queries.compliance_summary(s)
        finally:
            event.remove(engine,'before_cursor_execute',capture);event.remove(Host,'load',load);event.remove(Package,'load',load)
    aggregates=[q for q in statements if 'hosts' in q and 'count(' in q.lower()]
    assert len(aggregates)==2 and not loaded
    assert {g['key']:g['servers'] for g in body['groups']}=={'compliant':0,'overdue':300,'unknown':0}
    assert sum(b['packages'] for b in body['overdue_age_buckets'])==300*20
