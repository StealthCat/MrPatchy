"""Fleet lookup of servers running a container image by digest (#2584, part of #336)."""
import time

import pytest

from app import ssh, workload_image_search as wis
from app.db import Host, Session
from tests.test_workload_evidence import ID_A, ID_B, ID_C, IMG_1, IMG_2, container, now, report, store

URL='/api/workload-images'


def full(at,containers):
    # Docker read fully and Podman absent: a complete inventory.
    return report(at,containers,not_installed=['podman'])


def add(host_id,name=None,**kw):
    with Session() as s:
        s.add(Host(id=host_id,name=name or host_id,address='192.0.2.9',fingerprint='test',**kw));s.commit()


def lookup(client,digest=IMG_1):
    response=client.get(URL,params={'digest':digest})
    assert response.status_code==200,response.text
    return response.json()


def test_matches_across_servers_and_runtimes_with_stopped_containers(admin):
    add('h1','alpha');add('h2','beta');add('h3','gamma');t=now()
    both={'docker':{'accessible':True},'podman':{'accessible':True}}
    store(report(t,[container(ID_A,'web','running',IMG_1,'nginx:1.25'),
                    container(ID_B,'old','stopped',IMG_1,'nginx:latest'),
                    container(ID_C,'db','running',IMG_2,'postgres:16',runtime='podman')],runtimes=both),'h1')
    store(report(t,[container(ID_A,'api','running',IMG_1,None,runtime='podman')],
                 runtimes={'podman':{'accessible':True}},not_installed=['docker']),'h2')
    store(full(t,[container(ID_A,'cache','running',IMG_2,'redis:7')]),'h3')
    body=lookup(admin)
    assert body['digest']==IMG_1 and body['servers_searched']==3 and body['matched_servers']==2
    assert [m['host_id'] for m in body['matches']]==['h1','h2']
    first=body['matches'][0]
    assert first['state']=='current' and first['collected_at']==t and first['incomplete'] is False
    assert first['tags']==['nginx:1.25','nginx:latest']
    assert [(w['name'],w['state'],w['image_tag']) for w in first['workloads']]==[('web','running','nginx:1.25'),('old','stopped','nginx:latest')]
    assert body['matches'][1]['workloads']==[{'runtime':'podman','container_id':ID_A,'name':'api','state':'running','image_tag':None}]
    # A complete inventory without the digest is a verified absence, not an unknown.
    assert body['unknown']==[] and body['gaps']==[] and body['truncated'] is False
    assert [m['host_id'] for m in lookup(admin,IMG_2)['matches']]==['h1','h3']


def test_tag_never_selects_workloads_and_moved_tag_follows_digest(admin):
    add('h1');t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'app:latest')]),'h1')
    store(report(t+10,[container(ID_B,'web','running',IMG_2,'app:latest')]),'h1')
    assert lookup(admin,IMG_1)['matches']==[]
    moved=lookup(admin,IMG_2)['matches']
    assert [(m['host_id'],m['workloads'][0]['container_id']) for m in moved]==[('h1',ID_B)]
    assert admin.get(URL,params={'digest':'app:latest'}).status_code==400


@pytest.mark.parametrize('digest',['', 'sha256:'+'A'*64, 'sha256:'+'1'*63, 'sha512:'+'1'*64, IMG_1+' ', '<script>'])
def test_invalid_digest_is_rejected_without_echo(admin,digest):
    response=admin.get(URL,params={'digest':digest})
    assert response.status_code==400
    assert '<script>' not in response.text and 'A'*64 not in response.text


def test_missing_failed_and_incomplete_evidence_is_unknown_not_absent(admin):
    t=now()
    for host_id in ('clean','never','failed','denied','trunc','partial','rejected'):add(host_id)
    store(full(t,[container(ID_A,'web','running',IMG_2,'x:1')]),'clean')
    add('quiet');store(report(t,[container(ID_A,'web','running',IMG_2,'x:1')]),'quiet')
    store({'probe_error':'timeout'},'failed')
    store(report(t,[container(ID_A,'web','running',IMG_2,'x:1')],
                 runtimes={'docker':{'accessible':True},'podman':{'accessible':False,'reason':'permission_denied'}}),'denied')
    store(report(t,[container(ID_A,'web','running',IMG_2,'x:1')],truncated=True),'trunc')
    store(report(t,[container(ID_A,'web','running',IMG_2,'x:1')],
                 runtimes={'docker':{'accessible':True,'incomplete':'changed_during_collection'}}),'partial')
    store(report(t,[container(ID_A,'web','running',IMG_2,'x:1'),{'runtime':'docker','id':'bad'}]),'rejected')
    body=lookup(admin)
    assert body['matches']==[] and body['matched_servers']==0
    assert body['unknown_counts']=={'not_collected':1,'unavailable':1,'incomplete':5}
    assert {u['host_id']:u['reason'] for u in body['unknown']}=={
        'never':'not_collected','failed':'unavailable','denied':'incomplete','trunc':'incomplete',
        'partial':'incomplete','rejected':'incomplete','quiet':'incomplete'}
    assert all(u['message']==wis.UNKNOWN_REASONS[u['reason']] for u in body['unknown'])
    assert len(body['gaps'])==3 and all('unknown' in gap for gap in body['gaps'])
    assert body['servers_searched']==6


def test_match_from_stale_evidence_is_marked(admin):
    add('h1');t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'web:1')]),'h1')
    store({'probe_error':'probe_failed'},'h1')
    body=lookup(admin)
    assert [(m['host_id'],m['state'],m['collected_at']) for m in body['matches']]==[('h1','stale',t)]
    assert any('later failed collection' in gap for gap in body['gaps'])


def test_deleted_servers_are_excluded_and_disabled_servers_flagged(admin):
    from tests.test_route_roles import session_for
    add('live');add('off',enabled=False);add('gone');t=now()
    for host_id in ('live','off','gone'):store(report(t,[container(ID_A,'web','running',IMG_1,'w:1')]),host_id)
    with Session() as s:s.get(Host,'gone').deleted_at=time.time();s.commit()
    for client in (admin,session_for(admin,'viewer')):
        body=lookup(client)
        assert [(m['host_id'],m['enabled']) for m in body['matches']]==[('live',True),('off',False)]
        assert body['servers_searched']==2


def test_read_roles_no_write_method_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('lookup must not contact a server'))
    add('h1');store(report(now(),[container(ID_A,'web','running',IMG_1,'w:1')]),'h1')
    for role in ('viewer','operator'):
        reader=session_for(admin,role)
        assert [m['host_id'] for m in lookup(reader)['matches']]==['h1']
        assert reader.post(URL,json={'digest':IMG_1}).status_code==405
    admin.cookies.clear()
    assert admin.get(URL,params={'digest':IMG_1}).status_code==401


def test_results_are_bounded(admin,monkeypatch):
    monkeypatch.setattr(wis,'MAX_MATCHES',2);monkeypatch.setattr(wis,'MAX_UNKNOWN',1);t=now()
    for n in range(4):
        add(f'm{n}');store(report(t,[container(ID_A,'web','running',IMG_1,'w:1')]),f'm{n}')
    add('u1');add('u2')
    body=lookup(admin)
    assert body['matched_servers']==4 and [m['host_id'] for m in body['matches']]==['m0','m1']
    assert body['unknown_counts']['not_collected']==2 and len(body['unknown'])==1
    assert body['truncated'] is True
    assert any('More than 2 servers matched' in gap for gap in body['gaps'])
    assert any('first 1 unknown' in gap for gap in body['gaps'])
