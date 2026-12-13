import time
from types import SimpleNamespace

from app import posture_evidence
from app.db import Session
from tests.test_ssh_posture_fleet import add, ok
from tests.test_posture_reports import checks
from tests.test_route_roles import session_for


def test_coverage_counts_match_accessible_server_reports(admin):
    add('failure',ok(passwordauthentication='yes'))
    add('stale',ok(time.time()-90000))
    add('disabled',ok(),enabled=False)
    add('removed',ok(),deleted_at=1)
    with Session() as s:
        posture_evidence.store_checks(s,'failure',checks(time.time()))
        posture_evidence.store_checks(s,'stale',checks(time.time()-90000))
        s.commit()
    viewer=session_for(admin,'viewer')
    result=viewer.get('/api/posture/coverage').json()
    assert result['total']==result['affected']==2
    assert result['families']['ssh']=={'fail':1,'unknown':1,'not_applicable':0,'pass':0}
    assert result['families']['ssh']['unknown']==1
    assert result['families']['mac']['unknown']==2
    assert result['families']['sudo']['pass']==1
    assert result['servers'][0]['failed']==['ssh']
    assert result['servers'][0]['unknown']==['mac']
    assert result['servers'][1]['host_id']=='stale'
    assert all(sum(counts.values())==2 for counts in result['families'].values())
    assert all(key not in repr(result) for key in ('alice','/srv/private','disabled','removed','passwordauthentication'))


def test_large_fleet_queries_by_chunk_and_limits_links():
    class Reader:
        queries=0
        def scalars(self, query):
            assert 'inventory' not in str(query)
            self.queries+=1
            return []
    reader=Reader()
    hosts=[SimpleNamespace(enabled=True,deleted_at=0,id=str(i),name='Same') for i in range(5000)]
    result=posture_evidence.fleet_checks(reader,hosts)
    assert reader.queries==20
    assert result['affected']==5000 and len(result['servers'])==50
    assert all(c['unknown']==5000 for c in result['families'].values())
    assert [r['host_id'] for r in result['servers']]==sorted(h.id for h in hosts)[:50]
