"""Scoped posture reviews on synthetic findings. No host connections."""
import time

import pytest

from app import posture_evidence
from app.db import Audit, Session, Setting
from tests.test_mac_posture_evidence import add_host
from tests.test_posture_reports import checks
from tests.test_route_roles import session_for


URL = '/api/hosts/review/posture/reviews'


def collect(offset=0):
    raw=checks(time.time()+offset)
    raw['sudo']['rules'].append(dict(principal='hidden',nopasswd=True,all_commands=True))
    with Session() as session:
        posture_evidence.store_checks(session,'review',raw)
        session.commit()


def action(client, verb, **extra):
    data=client.get(URL).json()
    return client.post(URL,json=dict(action=verb,rule='sudo.no_nopasswd_all',revision=data['revision'],**extra))


def test_two_people_reassessment_revocation_and_audit(admin):
    add_host('review')
    collect()
    reviewer=session_for(admin,'admin')
    initial=admin.get(URL).json()
    assert initial['open_failures']==1
    assert action(admin,'request',reason='Maintenance',hours=2).status_code==200
    assert action(admin,'approve').status_code==403
    assert reviewer.post(URL,json=dict(action='approve',rule='sudo.no_nopasswd_all',
                                       revision=initial['revision'])).status_code==409
    assert action(reviewer,'approve').status_code==200
    report=admin.get(URL).json()
    assert report['open_failures']==0
    assert report['rows'][0]['state']=='accepted'
    assert report['rows'][0]['record']['reviewer']=='test-admin'
    assert 'hidden' not in repr(report)
    assert next(r for r in admin.get('/api/hosts/review/posture/checks').json()['checks']
                if r['ruleset']=='sudo')['state']=='fail'
    collect(1)
    updated=admin.get(URL).json()
    assert updated['rows'][0]['state']=='reassess' and updated['open_failures']==1
    assert action(reviewer,'approve').status_code==409
    assert action(admin,'remove').status_code==200
    assert admin.get(URL).json()['rows'][0]['state']=='open'
    with Session() as s:
        rows=s.query(Audit).filter(Audit.action.like('posture exception%')).order_by(Audit.id).all()
        assert [r.action.split()[-1] for r in rows]==['request','approve','remove']
        assert all('Maintenance' in r.detail and 'hidden' not in r.detail for r in rows)


def test_expiry_reopens_and_disabled_server_refuses_writes(admin):
    add_host('review')
    collect()
    reviewer=session_for(admin,'admin')
    assert action(admin,'request',reason='Review',hours=1).status_code==200
    assert action(reviewer,'approve').status_code==200
    from app.db import Host
    with Session() as s:
        entry=s.get(Setting,'posture-review:review')
        value=entry.value['sudo.no_nopasswd_all']
        record=value['record']
        entry.value={'sudo.no_nopasswd_all':dict(value,record={**record,
            **{k:record[k]-7200 for k in ('created_at','reviewed_at','expires_at')}})}
        s.get(Host,'review').enabled=False
        s.commit()
    report=admin.get(URL).json()
    assert report['open_failures']==1 and report['rows'][0]['state']=='expired'
    assert action(admin,'remove').status_code==409


@pytest.mark.parametrize('role',['viewer','operator'])
def test_private_to_administrators(admin,role):
    add_host('review')
    client=session_for(admin,role)
    assert client.get(URL).status_code==403
    assert client.post(URL,json={}).status_code==403


def test_invalid_storage_never_grants_a_review(admin):
    add_host('review')
    collect()
    with Session() as s:
        s.add(Setting(key='posture-review:review',value={'sudo.no_nopasswd_all':{'record':{}}}))
        s.commit()
    assert admin.get(URL).status_code==409
    assert admin.get('/api/hosts/review/posture/checks').json()['checks'][1]['state']=='fail'
