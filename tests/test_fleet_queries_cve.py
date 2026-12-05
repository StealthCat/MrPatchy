"""Saved fleet queries filtered by open CVE exposure (#2150, part of #344)."""
import time
from sqlalchemy import event
from app.db import Session
from app.advisories import ExposureHistory
from app import fleet_queries
from app.fleet_queries import EXPOSURES_PER_HOST,FleetFilter
from test_fleet_queries import add_host,add_package,save
from test_operations import login_as


def expose(host_id,cves,advisory='USN-1',package='openssl',resolved=0.0,first=None):
    first=time.time()-86400 if first is None else first
    with Session() as s:
        s.add(ExposureHistory(id=f'{host_id}:{advisory}:{package}',host_id=host_id,advisory_id=advisory,package=package,
            ecosystem='Ubuntu:24.04',cve_ids=cves,first_affected_at=first,first_affected_version='1.0',last_affected_at=first,
            last_affected_version='1.0',fixed_version='1.1',last_observed_at=first,last_status='affected',resolved_at=resolved,
            resolved_version='1.1' if resolved else '',resolved_status='fixed' if resolved else '',reopened=0))
        s.commit()


def results(client,query):
    response=client.get('/api/fleet/queries/'+query['id']+'/results')
    assert response.status_code==200,response.text
    return response.json()


def test_cve_filter_matches_exact_open_exposures_only(admin):
    exact=add_host('exact');prefix=add_host('prefix');resolved=add_host('resolved');deleted=add_host('deleted',deleted=5)
    listed=add_host('listed');never=add_host('never-scanned')
    expose(exact,'CVE-2024-1000')
    expose(prefix,'CVE-2024-10001,CVE-2024-10010')  # a prefix of another ID never matches
    expose(resolved,'CVE-2024-1000',resolved=time.time())
    expose(deleted,'CVE-2024-1000')
    expose(listed,'CVE-2023-9,CVE-2024-1000,CVE-2025-3')
    q=save(admin,'CVE',cve='cve-2024-1000')
    assert q['filter']['cve']=='CVE-2024-1000'
    body=results(admin,q)
    assert [h['name'] for h in body['hosts']]==['exact','listed'] and body['matched_hosts']==2
    assert 'not proof' in body['cve_coverage'] and 'uncertain leaves the exposure open' in body['cve_coverage']
    row=body['hosts'][0]
    assert row['matching_exposure_count']==1
    assert row['matching_exposures'][0]|{'first_affected_at':0,'last_affected_at':0,'last_observed_at':0}=={
        'advisory_id':'USN-1','package':'openssl','ecosystem':'Ubuntu:24.04','first_affected_at':0,'first_affected_version':'1.0',
        'last_affected_at':0,'last_affected_version':'1.0','last_observed_at':0,'last_status':'affected','fixed_version':'1.1','reopened':0}
    assert never not in [h['id'] for h in body['hosts']]


def test_cve_filter_combines_with_other_filters(admin):
    old=time.time()-30*86400
    a=add_host('alpha');b=add_host('bravo',os_name='Debian 12');c=add_host('charlie')
    for host in (a,b,c):expose(host,'CVE-2024-3094',package='xz-utils')
    add_package(a,'xz-utils',since=old);add_package(c,'xz-utils',since=time.time())
    body=results(admin,save(admin,'xz overdue on Ubuntu',cve='CVE-2024-3094',os='Ubuntu',overdue_only=True))
    assert [h['name'] for h in body['hosts']]==['alpha']
    assert body['hosts'][0]['matching_packages'][0]['name']=='xz-utils' and body['hosts'][0]['matching_exposure_count']==1


def test_queries_without_cve_keep_their_shape_and_stored_definition(admin):
    add_host('plain')
    q=save(admin,'Plain',os='Ubuntu')
    assert 'cve' not in q['filter']
    body=results(admin,q)
    assert 'cve_coverage' not in body and 'matching_exposures' not in body['hosts'][0]
    # A definition stored before this filter existed (no 'cve' key) still evaluates.
    assert fleet_queries.definition(FleetFilter(os='Ubuntu'))=={'os':'Ubuntu','package':'','state':'','enabled':None,'updates_only':False,'overdue_only':False}


def test_invalid_cve_is_rejected(admin):
    for bad in ('CVE-24-1','CVE-2024-123','2024-12345','CVE-2024-1234%','CVE-2024-1234,CVE-2024-5678'):
        assert admin.post('/api/fleet/queries',json={'name':'Bad '+bad,'filter':{'cve':bad}}).status_code==422,bad


def test_non_admins_cannot_run_cve_queries_but_keep_other_queries(client):
    login_as(client,'cve-admin','admin')
    host=add_host('exposed');expose(host,'CVE-2024-1000')
    cve=save(client,'CVE',cve='CVE-2024-1000');plain=save(client,'Plain')
    for role in ('viewer','operator'):
        login_as(client,'user-'+role,role)
        refused=client.get('/api/fleet/queries/'+cve['id']+'/results')
        assert refused.status_code==403 and 'matched_hosts' not in refused.text
        assert results(client,plain)['matched_hosts']==1
        assert client.post('/api/fleet/queries',json={'name':'Mine','filter':{'cve':'CVE-2024-1000'}}).status_code==403


def test_exposure_evidence_is_bounded_in_sql(admin):
    host=add_host('many')
    with Session() as s:
        s.bulk_insert_mappings(ExposureHistory,[{'id':f'e{i}','host_id':host,'advisory_id':f'USN-{i}','package':f'pkg-{i:04d}',
            'cve_ids':'CVE-2024-7777','first_affected_at':time.time(),'resolved_at':0} for i in range(300)])
        s.commit()
    q=save(admin,'Bounded',cve='CVE-2024-7777');loaded=[]
    load=lambda target,context:loaded.append(target)
    event.listen(ExposureHistory,'load',load)
    try:body=results(admin,q)
    finally:event.remove(ExposureHistory,'load',load)
    row=body['hosts'][0]
    assert row['matching_exposure_count']==300 and len(row['matching_exposures'])==EXPOSURES_PER_HOST
    assert [e['package'] for e in row['matching_exposures']]==[f'pkg-{i:04d}' for i in range(EXPOSURES_PER_HOST)]
    assert loaded==[]



def test_a_later_uncertain_scan_keeps_an_unresolved_exposure_and_says_so(admin):
    # Review of d7e54eb: record_history() keeps an affected exposure open when a later scan is uncertain.
    from app.advisories import record_history
    host=add_host('uncertain')
    def scan(status,at):
        with Session() as s:
            record_history(s,host,{'ecosystem':'Ubuntu:24.04','results':[{'package':{'name':'openssl'},'version':'1.0',
                'applicability':[{'advisory_id':'USN-9','status':status,'cve_ids':['CVE-2024-4444']}]}]},now=at)
            s.commit()
    scan('affected',10.0);scan('uncertain',20.0)
    body=results(admin,save(admin,'Uncertain',cve='CVE-2024-4444'))
    exposure=body['hosts'][0]['matching_exposures'][0]
    assert (exposure['last_affected_at'],exposure['last_observed_at'],exposure['last_status'])==(10.0,20.0,'uncertain')
    assert 'previously classified' in body['cve_coverage'] and 'uncertain leaves the exposure open' in body['cve_coverage']
