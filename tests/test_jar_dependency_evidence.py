"""Stored per-server host JAR dependency evidence and its read API (#2689, part of #336)."""
import time

import pytest

from app import host_lifecycle, ssh, worker, jar_dependency_evidence as je
from app.db import Host, HostJarDependencies, Session
from target import bridge
from tests.test_jar_dependency_collector import maven, write_jar

URL='/api/hosts/jar-host/jar-dependencies'
JAVA='/usr/share/java'
OPT='/opt'


def now():
    return int(time.time())


def root(path,archives=(),accessible=True,reason=None):
    item={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':accessible}
    if accessible:item['archives']=list(archives)
    else:item['reason']=reason or 'unreadable'
    return item


def archive(path,*coords,readable=True):
    item={'path':path,'readable':readable}
    if readable:item['poms']=[{'group_id':g,'artifact_id':a,'version':v} for g,a,v in coords]
    return item


def report(at,roots=(),**extra):
    return {'version':1,'collected_at':at,'roots':list(roots),**extra}


def lang3(version='3.14.0',path=JAVA+'/commons-lang3.jar'):
    return archive(path,('org.apache.commons','commons-lang3',version))


def add_host(host_id='jar-host',**kw):
    with Session() as s:
        s.add(Host(id=host_id,name='JAR host',address='192.0.2.11',fingerprint='test',**kw));s.commit()


def store(raw,host_id='jar-host',at=None):
    with Session() as s:
        attempt=je.store(s,host_id,raw,at or time.time());s.commit()
        return attempt


def coords(evidence):
    return [(c['group_id'],c['artifact_id'],c['version']) for c in evidence['components']]


def test_verified_report_is_stored_with_archives_components_and_coverage(admin):
    add_host();t=now()
    shaded=archive(OPT+'/app/app.jar',('com.example','app','1.0'),('com.google.guava','guava','33.0.0-jre'))
    attempt=store(report(t,[root(JAVA,[lang3()]),root(OPT,[shaded])]))
    assert attempt['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['failure'] is None and 'container images' in body['coverage']
    ev=body['evidence']
    assert ev['collected_at']==t and ev['truncated'] is False and ev['source_truncated'] is False and ev['rejected']==0
    assert coords(ev)==[('com.example','app','1.0'),('com.google.guava','guava','33.0.0-jre'),
                        ('org.apache.commons','commons-lang3','3.14.0')]
    assert ev['components'][2]['purl']=='pkg:maven/org.apache.commons/commons-lang3@3.14.0'
    assert {a['path']:a['status'] for a in ev['archives']}=={JAVA+'/commons-lang3.jar':'identified',OPT+'/app/app.jar':'shaded'}
    assert [(r['path'],r['status'],r['components']) for r in ev['roots']]==[(OPT,'accessible',2),(JAVA,'accessible',1)]
    assert 'changes' not in ev


def test_no_reported_root_is_unknown_not_absent(admin):
    add_host();t=now()
    store(report(t))
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_partial_access_keeps_inaccessible_unreadable_and_rejected_records_as_gaps(admin):
    add_host();t=now()
    bad=archive(JAVA+'/bad.jar',('org.example','bad','${project.version}'))
    store(report(t,[root(JAVA,[lang3(),bad,archive(JAVA+'/broken.jar',readable=False)]),
                    root(OPT,accessible=False,reason='time_budget')]))
    ev=admin.get(URL).json()['evidence']
    assert {r['path']:r['status'] for r in ev['roots']}=={JAVA:'accessible',OPT:'inaccessible'}
    assert ev['rejected']==1 and coords(ev)==[('org.apache.commons','commons-lang3','3.14.0')]
    assert any(OPT in gap and 'unknown' in gap for gap in ev['gaps'])
    assert any('could not be read' in gap for gap in ev['gaps'])
    assert any('malformed or conflicting pom.properties' in gap for gap in ev['gaps'])


def test_all_roots_inaccessible_is_a_failure_that_keeps_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[root(JAVA,[lang3()])]))
    attempt=store(report(t,[root(JAVA,accessible=False),root(OPT,accessible=False,reason='symlink')]))
    assert attempt=={'at':attempt['at'],'outcome':'failed','reason':'roots_inaccessible'}
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==je.PROBE_FAILURES['roots_inaccessible']
    assert body['evidence']['collected_at']==t-60 and coords(body['evidence'])==[('org.apache.commons','commons-lang3','3.14.0')]


def test_source_truncation_is_kept_when_normalize_sees_no_overflow(admin):
    add_host();t=now()
    store(report(t,[root(JAVA,[lang3()])],truncated=True))
    ev=admin.get(URL).json()['evidence']
    assert ev['truncated'] is True and ev['source_truncated'] is True
    assert any('more JAR scan roots or archives than it listed' in gap for gap in ev['gaps'])


def test_normalizer_truncation_is_reported_without_source_flag(admin,monkeypatch):
    add_host();t=now()
    monkeypatch.setattr(je.inventory,'MAX_ARCHIVES',1)
    store(report(t,[root(JAVA,[lang3(),lang3('3.13.0',JAVA+'/other.jar')])]))
    ev=admin.get(URL).json()['evidence']
    assert ev['truncated'] is True and ev['source_truncated'] is False
    assert not any('than it listed' in gap for gap in ev['gaps'])
    assert any('incomplete' in gap for gap in ev['gaps'])


@pytest.mark.parametrize('raw',[
    None,[],'report',{'version':2,'collected_at':1,'roots':[]},{'version':True,'collected_at':1,'roots':[]},
    {'version':1,'collected_at':'1','roots':[]},{'version':1,'collected_at':1.5,'roots':[]},
    {'version':1,'collected_at':True,'roots':[]},{'version':1,'collected_at':0,'roots':[]},
    {'version':1,'collected_at':1,'roots':{}},{'version':1,'collected_at':1},
    {'version':1,'collected_at':1,'environments':[]},
])
def test_malformed_reports_are_failures(admin,raw):
    add_host()
    assert store(raw)['reason']=='malformed_output'
    assert admin.get(URL).json()['state']=='unavailable'


@pytest.mark.parametrize('roots',[[{}],[None],['host'],[{},None,7],
                                  [{'id':'x','scope':'host','path':'relative','accessible':True,'archives':[]}],
                                  [root(JAVA,[lang3()]),root(JAVA,[lang3('3.13.0')])]])
def test_listed_but_unattributable_roots_never_replace_verified_evidence(admin,monkeypatch,roots):
    add_host();t=now()
    store(report(t-60,[root(JAVA,[lang3()])]))
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t,roots))
    with Session() as s:worker.probe_jar_dependencies(s,s.get(Host,'jar-host'))
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['last_attempt']['reason']=='malformed_output'
    assert body['failure']==je.PROBE_FAILURES['malformed_output']
    assert body['evidence']['collected_at']==t-60 and coords(body['evidence'])==[('org.apache.commons','commons-lang3','3.14.0')]


def test_empty_and_partial_controls_still_store_after_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[root(JAVA,[lang3()])]))
    assert store(report(t-30,[root(JAVA,[lang3('3.15.0')]),{}]))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert coords(ev)==[('org.apache.commons','commons-lang3','3.15.0')] and ev['rejected']==1
    assert store(report(t))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_future_report_is_rejected_and_skew_is_bounded(admin):
    add_host();t=now()
    assert store(report(t+3600),at=t)['reason']=='malformed_output'
    assert store(report(t+je.FUTURE_SKEW),at=t)['outcome']=='stored'


def test_older_and_failed_collections_never_replace_newer_good_evidence(admin):
    add_host();t=now()
    store(report(t,[root(JAVA,[lang3('3.14.0')])]))
    assert store(report(t-10,[root(JAVA,[lang3('3.0.0')])]))['outcome']=='ignored_older'
    assert store(report(t,[root(JAVA,[lang3('3.1.0')])]))['outcome']=='ignored_older'
    assert store({'probe_error':'timeout'})['outcome']=='failed'
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==je.PROBE_FAILURES['timeout']
    assert coords(body['evidence'])==[('org.apache.commons','commons-lang3','3.14.0')]
    assert store(report(t+1,[root(JAVA,[lang3('3.15.0')])]))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and coords(body['evidence'])==[('org.apache.commons','commons-lang3','3.15.0')]


@pytest.mark.parametrize('error',['secret /root/path text',7,None,['timeout']])
def test_unknown_probe_error_is_not_echoed(admin,error):
    add_host()
    attempt=store({'probe_error':error})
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
    with Session() as s:worker.probe_jar_dependencies(s,s.get(Host,'jar-host'))
    body=admin.get(URL).json()
    assert body['state']=='unavailable' and body['last_attempt']['reason']==reason
    assert body['failure']==je.PROBE_FAILURES[reason]
    assert '198.51.100.7' not in str(body) and '/secret' not in str(body)


def test_worker_probe_uses_the_fixed_bridge_action(admin,monkeypatch):
    add_host();t=now();calls=[]
    def call(host,payload,timeout=None):
        calls.append((host.id,payload,timeout));return report(t,[root(JAVA,[lang3()])])
    monkeypatch.setattr(ssh,'call',call)
    with Session() as s:worker.probe_jar_dependencies(s,s.get(Host,'jar-host'))
    assert calls==[('jar-host',{'action':'jar-dependencies'},60)]
    assert admin.get(URL).json()['evidence']['components'][0]['artifact_id']=='commons-lang3'


def test_worker_probe_skips_inactive_servers(admin,monkeypatch):
    add_host()
    def inactive(*a,**k):raise host_lifecycle.Inactive('disabled')
    monkeypatch.setattr(ssh,'call',inactive)
    with Session() as s:worker.probe_jar_dependencies(s,s.get(Host,'jar-host'))
    assert admin.get(URL).json()['state']=='not_collected'


def test_worker_probe_storage_failure_is_audited_not_raised(admin,monkeypatch):
    from app.db import Audit
    add_host();t=now()
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t))
    def broken(*a,**k):raise RuntimeError('db down')
    monkeypatch.setattr(je,'store',broken)
    with Session() as s:worker.probe_jar_dependencies(s,s.get(Host,'jar-host'))
    with Session() as s:
        assert s.query(Audit).filter(Audit.action=='JAR dependency inventory not stored').count()==1


def test_inventory_refresh_runs_the_jar_probe_after_python():
    import inspect
    source=inspect.getsource(worker.update_repos)
    assert source.index('probe_python_dependencies(s,h)')<source.index('probe_jar_dependencies(s,h)')


def test_end_to_end_bridge_report_round_trips(admin,tmp_path,monkeypatch):
    java=tmp_path/'usr-share-java';opt=tmp_path/'opt';java.mkdir();opt.mkdir()
    monkeypatch.setattr(bridge,'JARDEP_ROOTS',(str(java),str(tmp_path/'absent'),str(opt)))
    write_jar(java/'commons-lang3.jar',maven('org.apache.commons','commons-lang3','3.14.0'))
    write_jar(opt/'app'/'app.jar',{**maven('com.example','app','1.0'),**maven('com.google.guava','guava','33.0.0-jre')})
    add_host()
    assert store(bridge.handle({'action':'jar-dependencies'}))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert coords(ev)==[('com.example','app','1.0'),('com.google.guava','guava','33.0.0-jre'),
                        ('org.apache.commons','commons-lang3','3.14.0')]
    assert {a['path'].rsplit('/',1)[1]:a['status'] for a in ev['archives']}=={'app.jar':'shaded','commons-lang3.jar':'identified'}
    assert ev['rejected']==0 and ev['truncated'] is False


def test_read_roles_retained_hosts_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host(enabled=False)
    assert admin.get(URL).json()['state']=='not_collected'
    for role in ('viewer','operator'):
        reader=session_for(admin,role)
        assert reader.get(URL).status_code==200
        assert reader.post(URL,json={}).status_code==405
    with Session() as s:s.get(Host,'jar-host').deleted_at=time.time();s.commit()
    assert session_for(admin,'viewer').get(URL).status_code==403
    assert admin.get(URL).status_code==200
    assert admin.get('/api/hosts/missing/jar-dependencies').status_code==404


def test_new_table_is_additive_and_idempotent(admin):
    from sqlalchemy import inspect
    from app.db import engine,init
    HostJarDependencies.__table__.drop(engine)
    init();init()
    assert 'host_jar_dependencies' in inspect(engine).get_table_names()
