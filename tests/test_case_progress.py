import pytest

from app import incidents
from app.db import Session,Host
from app.identity import User
from tests import test_incidents

recorded=test_incidents.recorded


@pytest.fixture
def pair(recorded):
    identifier,report=recorded
    with Session() as s:
        incidents.record(s,'b','other',report)
        s.commit()
        first=s.get(incidents.Incident,identifier)
        related=incidents.digest({'host':'b','path':'/tmp/fixture','sha256':'a'*64})
        body={'reason':'Reviewed the repair and records','scan_id':first.scan_id,'expected_revision':0}
        return ('/api/hosts/a/security/incidents/'+identifier,
                dict(body,progress='patched',expected_updated=first.updated),
                dict(body,related_id=related,related_host='b',related_scan='other'))


def test_progress_is_manual_revisioned_and_scan_specific(admin,pair,recorded):
    base,payload,link=pair
    url=base+'/case/progress'
    assert admin.put(url,json=dict(payload,progress='verified_recovered')).status_code==422
    assert admin.put(url,json=dict(payload,expected_updated=1)).status_code==409
    assert admin.put(url,json=payload).json()['progress']=='patched'
    assert admin.post(base+'/case/detections',json=link).status_code==409
    verify=dict(payload,progress='verified_recovered',expected_revision=1)
    assert admin.put(url,json=verify).json()['progress']=='verified_recovered'
    assert admin.post(base+'/notes',json={'category':'verification','note':'Checked repaired file.'}).status_code==200
    timeline=admin.get(base+'/timeline').json()['items']
    assert next(x for x in timeline if x['kind']=='note')['details']['category']=='verification'
    entry=next(x for x in timeline if x['kind']=='case-progress' and x['details']['to']=='verified_recovered')
    assert entry['actor']=='admin' and entry['details']['expected_revision']==1
    assert entry['details']['reason']==payload['reason']
    with Session() as s:
        row=s.get(incidents.Incident,recorded[0])
        assert row.state=='open' and row.updated==payload['expected_updated']
        assert incidents.digest(row.evidence)==entry['details']['evidence_digest']
        incidents.record(s,'a','again',recorded[1])
        s.commit()
        assert s.get(incidents.Scan,'scan-1').report==recorded[1]
    assert 'progress' not in admin.get(base+'/case').json()
    assert admin.put(url,json=dict(payload,expected_revision=2)).status_code==409


def test_related_scans_keep_both_identities_after_recurrence_and_removal(admin,pair,recorded):
    base,_,payload=pair
    url=base+'/case/detections'
    assert admin.post(url,json=dict(payload,related_host='a')).status_code==404
    assert admin.post(url,json=dict(payload,related_scan='wrong')).status_code==409
    assert admin.post(url,json=dict(payload,related_host='a',related_id=recorded[0],related_scan='scan-1')).status_code==422
    item=admin.post(url,json=payload).json()['links'][0]
    assert item['source_scan_id']=='scan-1' and item['scan_id']=='other'
    assert item['host_id']=='b' and item['incident_id']==payload['related_id']
    payload['expected_revision']=1
    assert admin.post(url,json=payload).status_code==422
    with Session() as s:
        assert item['evidence_digest']==incidents.digest(s.get(incidents.Incident,item['incident_id']).evidence)
        incidents.record(s,'b','later',recorded[1])
        s.commit()
    assert admin.post(url,json=payload).status_code==409
    assert admin.get(base+'/case').json()['links']==[item]
    assert admin.request('DELETE',base+'/case/links/'+item['id'],json={
        'reason':'Investigations now separate','expected_revision':1}).json()['links']==[]
    assert [x['details']['link'] for x in admin.get(base+'/timeline').json()['items']
            if x['kind']=='case-link']==[item,item]
    with Session() as s:
        s.get(Host,'b').deleted_at=10
        s.commit()
    assert admin.post(url,json=dict(payload,expected_revision=2,related_scan='later')).status_code==404


@pytest.mark.parametrize('role',['operator','viewer'])
def test_progress_scope(admin,pair,role):
    base,payload,link=pair
    other=base.replace('/hosts/a/','/hosts/b/')
    assert admin.put(other+'/case/progress',json=payload).status_code==404
    assert admin.post(other+'/case/detections',json=link).status_code==404
    with Session() as s:
        s.get(User,'admin').role=role
        s.commit()
    assert admin.get(base+'/case').status_code==403
    assert admin.put(base+'/case/progress',json=payload).status_code==403
    assert admin.post(base+'/case/detections',json=link).status_code==403


def test_simultaneous_case_writes_have_one_winner(admin,pair):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    base,payload,link=pair
    gate=Barrier(2,timeout=10)

    def attempt(method,path,body):
        gate.wait()
        return admin.request(method,base+'/case/'+path,json=body).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        first=pool.submit(attempt,'PUT','progress',payload)
        second=pool.submit(attempt,'POST','detections',link)
        assert sorted([first.result(),second.result()])==[200,409]
    state=admin.get(base+'/case').json()
    assert state['revision']==1 and bool(state['links'])!=bool(state.get('progress'))
