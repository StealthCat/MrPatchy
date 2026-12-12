"""Stored per-server host Python dependency evidence and its read API (#2594, part of #336)."""
import time

import pytest

from app import host_lifecycle, ssh, worker, python_dependency_evidence as pe
from app.db import Host, HostPythonDependencies, Session
from target import bridge
from tests.test_python_dependency_collector import dist_info

URL='/api/hosts/py-host/python-dependencies'


def now():
    return int(time.time())


def env(path,dists=(),accessible=True,reason=None):
    item={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':accessible}
    if accessible:item['distributions']=list(dists)
    else:item['reason']=reason or 'unreadable'
    return item


def dist(name,version,installer=None):
    item={'name':name,'version':version,'format':'dist-info'}
    if installer:item['installer']=installer
    return item


SITE='/usr/lib/python3.12/site-packages'
LOCAL='/usr/local/lib/python3.12/dist-packages'


def report(at,environments=(),truncated=False):
    return {'version':1,'collected_at':at,'environments':list(environments),'unreadable_roots':[],'truncated':truncated}


def add_host(host_id='py-host',**kw):
    with Session() as s:
        s.add(Host(id=host_id,name='Python host',address='192.0.2.10',fingerprint='test',**kw));s.commit()


def store(raw,host_id='py-host',at=None):
    with Session() as s:
        attempt=pe.store(s,host_id,raw,at or time.time());s.commit()
        return attempt


def test_verified_report_is_stored_with_components_and_coverage(admin):
    add_host();t=now()
    attempt=store(report(t,[env(SITE,[dist('Requests','2.31.0','pip'),dist('six','1.16.0')])]))
    assert attempt['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['failure'] is None and 'virtualenvs' in body['coverage']
    ev=body['evidence']
    assert ev['collected_at']==t and ev['truncated'] is False and ev['rejected']==0
    assert [(c['name'],c['version'],c['purl']) for c in ev['components']]==[
        ('requests','2.31.0','pkg:pypi/requests@2.31.0'),('six','1.16.0','pkg:pypi/six@1.16.0')]
    assert [(e['path'],e['status'],e['components']) for e in ev['environments']]==[(SITE,'accessible',2)]
    # #2608: the first verified report has no baseline, so no change set rather than "everything added".
    assert ev['changes'] is None


def test_no_reported_environment_is_unknown_not_absent(admin):
    add_host();t=now()
    store(report(t))
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_partial_access_keeps_inaccessible_and_rejected_records_as_gaps(admin):
    add_host();t=now()
    store(report(t,[env(SITE,[dist('ok','1.0'),{'name':'bad name','version':'1','format':'dist-info'}]),
                    env(LOCAL,accessible=False,reason='permission_denied')]))
    ev=admin.get(URL).json()['evidence']
    assert {e['path']:e['status'] for e in ev['environments']}=={SITE:'accessible',LOCAL:'inaccessible'}
    assert ev['rejected']==1 and [c['name'] for c in ev['components']]==['ok']
    assert any(LOCAL in gap and 'unknown' in gap for gap in ev['gaps'])
    assert any('malformed or conflicting' in gap for gap in ev['gaps'])


def test_all_environments_unreadable_is_a_failure_that_keeps_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('ok','1.0')])]))
    attempt=store(report(t,[env(SITE,accessible=False),env(LOCAL,accessible=False,reason='time_budget')]))
    assert attempt=={'at':attempt['at'],'outcome':'failed','reason':'environments_inaccessible'}
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==pe.PROBE_FAILURES['environments_inaccessible']
    assert body['evidence']['collected_at']==t-60 and [c['name'] for c in body['evidence']['components']]==['ok']


def test_collector_truncation_is_kept_when_normalize_sees_no_overflow(admin):
    add_host();t=now()
    store(report(t,[env(SITE,[dist('ok','1.0')])],truncated=True))
    ev=admin.get(URL).json()['evidence']
    assert ev['truncated'] is True and ev['source_truncated'] is True
    assert any('more Python environments than it listed' in gap for gap in ev['gaps'])


@pytest.mark.parametrize('raw',[
    None,[],{'version':2,'collected_at':1,'environments':[]},{'version':True,'collected_at':1,'environments':[]},
    {'version':1,'collected_at':'1','environments':[]},{'version':1,'collected_at':1.5,'environments':[]},
    {'version':1,'collected_at':True,'environments':[]},{'version':1,'collected_at':0,'environments':[]},
    {'version':1,'collected_at':1,'environments':{}},{'version':1,'collected_at':1},
])
def test_malformed_reports_are_failures(admin,raw):
    add_host()
    assert store(raw)['reason']=='malformed_output'
    assert admin.get(URL).json()['state']=='unavailable'


@pytest.mark.parametrize('environments',[[{}],[None],['host'],[{},None,7]])
def test_listed_but_unattributable_environments_never_replace_verified_evidence(admin,monkeypatch,environments):
    # #2598: a nonempty list with no valid environment is malformed, not an empty host.
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('Requests','2.31.0')])]))
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t,environments))
    with Session() as s:worker.probe_python_dependencies(s,s.get(Host,'py-host'))
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['last_attempt']['reason']=='malformed_output'
    assert body['failure']==pe.PROBE_FAILURES['malformed_output']
    assert body['evidence']['collected_at']==t-60 and [c['name'] for c in body['evidence']['components']]==['requests']


def test_empty_and_partial_controls_still_store_after_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('Requests','2.31.0')])]))
    assert store(report(t-30,[env(SITE,[dist('ok','1.0')]),{}]))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert [c['name'] for c in ev['components']]==['ok'] and ev['rejected']==1
    assert store(report(t))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_future_report_is_rejected(admin):
    add_host();t=now()
    assert store(report(t+3600),at=t)['reason']=='malformed_output'


def test_older_and_failed_collections_never_replace_newer_good_evidence(admin):
    add_host();t=now()
    store(report(t,[env(SITE,[dist('new','2.0')])]))
    assert store(report(t-10,[env(SITE,[dist('old','1.0')])]))['outcome']=='ignored_older'
    assert store(report(t,[env(SITE,[dist('same','1.0')])]))['outcome']=='ignored_older'
    assert store({'probe_error':'timeout'})['outcome']=='failed'
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==pe.PROBE_FAILURES['timeout']
    assert [c['name'] for c in body['evidence']['components']]==['new']
    assert store(report(t+1,[env(SITE,[dist('newer','3.0')])]))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and [c['name'] for c in body['evidence']['components']]==['newer']


SITE_KEY='host:'+SITE.strip('/').replace('/','-')
LOCAL_KEY='host:'+LOCAL.strip('/').replace('/','-')


def test_newer_verified_report_stores_changes_against_the_previous_one(admin):
    # #2608: added, removed and version-changed packages are recorded by component key.
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('Requests','2.31.0','pip'),dist('six','1.16.0'),dist('idna','3.6')])]))
    store(report(t,[env(SITE,[dist('requests','2.32.3','pip'),dist('six','1.16.0'),dist('urllib3','2.2.1')])]))
    changes=admin.get(URL).json()['evidence']['changes']
    assert changes=={'added':[f'{SITE_KEY}|urllib3'],'removed':[f'{SITE_KEY}|idna'],
                     'changed':[f'{SITE_KEY}|requests'],'unknown_environments':[]}


def test_unreadable_or_incomplete_environments_are_unknown_not_removed(admin):
    add_host();t=now()
    store(report(t-90,[env(SITE,[dist('six','1.16.0')]),env(LOCAL,[dist('flask','3.0.0')])]))
    # LOCAL became inaccessible: its package is unknown, not removed.
    store(report(t-60,[env(SITE,[dist('six','1.16.0')]),env(LOCAL,accessible=False,reason='permission_denied')]))
    changes=admin.get(URL).json()['evidence']['changes']
    assert changes['removed']==[] and changes['added']==[] and changes['unknown_environments']==[LOCAL_KEY]
    # LOCAL readable again but with a skipped record: still incomplete, so flask is not "added".
    store(report(t-30,[env(SITE,[dist('six','1.16.0')]),env(LOCAL,[dist('flask','3.0.0'),{'name':'bad name','version':'1','format':'dist-info'}])]))
    changes=admin.get(URL).json()['evidence']['changes']
    assert changes['added']==[] and changes['unknown_environments']==[LOCAL_KEY]
    # An environment missing from the newer report entirely is unknown too.
    store(report(t,[env(SITE,[dist('six','1.16.0')])]))
    changes=admin.get(URL).json()['evidence']['changes']
    assert changes=={'added':[],'removed':[],'changed':[],'unknown_environments':[LOCAL_KEY]}


def test_failed_and_older_reports_keep_the_last_verified_changes(admin):
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('six','1.16.0')])]))
    store(report(t,[env(SITE,[dist('six','1.17.0')])]))
    expected={'added':[],'removed':[],'changed':[f'{SITE_KEY}|six'],'unknown_environments':[]}
    assert store({'probe_error':'timeout'})['outcome']=='failed'
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['evidence']['changes']==expected
    assert store(report(t-30,[env(SITE,[dist('other','1.0')])]))['outcome']=='ignored_older'
    assert admin.get(URL).json()['evidence']['changes']==expected


def test_evidence_stored_before_changes_still_reads_and_becomes_a_baseline(admin):
    add_host();t=now()
    store(report(t-60,[env(SITE,[dist('six','1.16.0')])]))
    with Session() as s:
        row=s.get(HostPythonDependencies,'py-host');legacy=dict(row.evidence);legacy.pop('changes');row.evidence=legacy;s.commit()
    assert 'changes' not in admin.get(URL).json()['evidence']
    store(report(t,[env(SITE,[dist('six','1.16.0'),dist('idna','3.6')])]))
    assert admin.get(URL).json()['evidence']['changes']['added']==[f'{SITE_KEY}|idna']


def test_unknown_probe_error_is_not_echoed(admin):
    add_host()
    attempt=store({'probe_error':'secret /root/path text'})
    assert attempt['reason']=='probe_failed'
    assert 'secret' not in str(admin.get(URL).json())


@pytest.mark.parametrize('error,reason',[
    (RuntimeError('Unsupported action'),'helper_unavailable'),
    (TimeoutError('read timed out at /secret'),'timeout'),
    (RuntimeError('deadline exceeded'),'timeout'),
    (OSError('connection reset by 198.51.100.7'),'probe_failed'),
])
def test_worker_probe_records_old_helpers_and_transport_failures(admin,monkeypatch,error,reason):
    add_host()
    def fail(*a,**k):raise error
    monkeypatch.setattr(ssh,'call',fail)
    with Session() as s:worker.probe_python_dependencies(s,s.get(Host,'py-host'))
    body=admin.get(URL).json()
    assert body['state']=='unavailable' and body['last_attempt']['reason']==reason
    assert body['failure']==pe.PROBE_FAILURES[reason]
    assert '198.51.100.7' not in str(body) and '/secret' not in str(body)


def test_worker_probe_uses_the_fixed_bridge_action(admin,monkeypatch):
    add_host();t=now();calls=[]
    def call(host,payload,timeout=None):
        calls.append((host.id,payload,timeout));return report(t,[env(SITE,[dist('ok','1.0')])])
    monkeypatch.setattr(ssh,'call',call)
    with Session() as s:worker.probe_python_dependencies(s,s.get(Host,'py-host'))
    assert calls==[('py-host',{'action':'python-dependencies'},60)]
    assert admin.get(URL).json()['evidence']['components'][0]['name']=='ok'


def test_worker_probe_skips_inactive_servers(admin,monkeypatch):
    add_host()
    def inactive(*a,**k):raise host_lifecycle.Inactive('disabled')
    monkeypatch.setattr(ssh,'call',inactive)
    with Session() as s:worker.probe_python_dependencies(s,s.get(Host,'py-host'))
    assert admin.get(URL).json()['state']=='not_collected'


def test_worker_probe_storage_failure_is_audited_not_raised(admin,monkeypatch):
    from app.db import Audit
    add_host();t=now()
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t))
    def broken(*a,**k):raise RuntimeError('db down')
    monkeypatch.setattr(pe,'store',broken)
    with Session() as s:worker.probe_python_dependencies(s,s.get(Host,'py-host'))
    with Session() as s:
        assert s.query(Audit).filter(Audit.action=='Python dependency inventory not stored').count()==1


def test_inventory_refresh_runs_the_python_probe_after_containers():
    import inspect
    source=inspect.getsource(worker.update_repos)
    assert source.index('probe_container_workloads(s,h)')<source.index('probe_python_dependencies(s,h)')


def test_end_to_end_bridge_report_round_trips(admin,tmp_path,monkeypatch):
    lib=tmp_path/'usr-lib';lib.mkdir()
    monkeypatch.setattr(bridge,'PYDEP_ROOTS',(str(lib),str(tmp_path/'absent')))
    site=lib/'python3.12'/'site-packages'
    dist_info(site,'Requests','2.31.0',installer='pip')
    add_host()
    assert store(bridge.handle({'action':'python-dependencies'}))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert [(c['name'],c['installer'],c['environment']) for c in ev['components']]==[
        ('requests','pip','host:'+str(site).strip('/').replace('/','-'))]


def test_read_roles_retained_hosts_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host(enabled=False)
    assert admin.get(URL).json()['state']=='not_collected'
    for role in ('viewer','operator'):
        reader=session_for(admin,role)
        assert reader.get(URL).status_code==200
        assert reader.post(URL,json={}).status_code==405
    with Session() as s:s.get(Host,'py-host').deleted_at=time.time();s.commit()
    assert session_for(admin,'viewer').get(URL).status_code==403
    assert admin.get(URL).status_code==200
    assert admin.get('/api/hosts/missing/python-dependencies').status_code==404


def test_new_table_is_additive_and_idempotent(admin):
    from sqlalchemy import inspect
    from app.db import engine,init
    HostPythonDependencies.__table__.drop(engine)
    init();init()
    assert 'host_python_dependencies' in inspect(engine).get_table_names()
