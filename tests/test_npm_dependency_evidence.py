"""Stored per-server host npm dependency evidence and its read API (#2693, part of #336)."""
import time

import pytest

from app import host_lifecycle, ssh, worker, npm_dependency_evidence as ne
from app.db import Host, HostNpmDependencies, Session
from target import bridge
from tests.test_npm_dependency_collector import INTEGRITY, hidden, lock

URL='/api/hosts/npm-host/npm-dependencies'
WEB='/opt/web'
API='/srv/api'


def now():
    return int(time.time())


def project(path,packages=None,accessible=True,source='package-lock.json',version=3,reason=None):
    item={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'source':source,'accessible':accessible}
    if accessible:
        item['lockfile_version']=version
        if packages is not None:item['packages']=dict(packages)
    else:item['reason']=reason or 'unreadable'
    return item


def pad(version='1.3.0'):
    return {'node_modules/left-pad':{'version':version,'integrity':INTEGRITY}}


def report(at,projects=(),**extra):
    return {'version':1,'collected_at':at,'projects':list(projects),**extra}


def add_host(host_id='npm-host',**kw):
    with Session() as s:
        s.add(Host(id=host_id,name='npm host',address='192.0.2.12',fingerprint='test',**kw));s.commit()


def store(raw,host_id='npm-host',at=None):
    with Session() as s:
        attempt=ne.store(s,host_id,raw,at or time.time());s.commit()
        return attempt


def packages(evidence):
    return [(c['project'],c['name'],c['version']) for c in evidence['components']]


def test_verified_report_is_stored_with_projects_components_and_coverage(admin):
    add_host();t=now()
    api={'node_modules/express':{'version':'4.19.2'},'node_modules/@scope/util':{'version':'2.0.0','dev':True},
         'node_modules/express/node_modules/left-pad':{'version':'1.1.0'}}
    attempt=store(report(t,[project(WEB,pad()),project(API,api,source='npm-shrinkwrap.json',version=2)]))
    assert attempt['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['failure'] is None and 'container images' in body['coverage']
    ev=body['evidence']
    assert ev['collected_at']==t and ev['truncated'] is False and ev['source_truncated'] is False and ev['rejected']==0
    assert packages(ev)==[('host:opt-web','left-pad','1.3.0'),('host:srv-api','@scope/util','2.0.0'),
                          ('host:srv-api','express','4.19.2'),('host:srv-api','left-pad','1.1.0')]
    util=next(c for c in ev['components'] if c['name']=='@scope/util')
    assert util['purl']=='pkg:npm/%40scope/util@2.0.0' and util['dev'] is True
    assert [(p['path'],p['status'],p['source'],p['components']) for p in ev['projects']]==[
        (WEB,'accessible','package-lock.json',1),(API,'accessible','npm-shrinkwrap.json',3)]
    assert 'changes' not in ev and 'resolved' not in str(ev)


def test_same_package_in_two_projects_stays_two_components(admin):
    add_host();t=now()
    store(report(t,[project(WEB,pad()),project(API,pad())]))
    ev=admin.get(URL).json()['evidence']
    assert [c['key'] for c in ev['components']]==['host:opt-web|node_modules/left-pad','host:srv-api|node_modules/left-pad']


def test_no_reported_project_is_unknown_not_absent(admin):
    add_host();t=now()
    store(report(t))
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_partial_access_keeps_inaccessible_unsupported_and_rejected_records_as_gaps(admin):
    add_host();t=now()
    bad={**pad(),'node_modules/bad':{'version':'not a version'}}
    store(report(t,[project(WEB,bad),project('/opt/legacy',{},version=1),project('/srv/broken'),
                    project(API,accessible=False,reason='time_budget')]))
    ev=admin.get(URL).json()['evidence']
    assert {p['path']:p['status'] for p in ev['projects']}=={
        WEB:'accessible','/opt/legacy':'unsupported','/srv/broken':'unreadable',API:'inaccessible'}
    assert ev['rejected']==1 and packages(ev)==[('host:opt-web','left-pad','1.3.0')]
    assert any(API in gap and 'not accessible' in gap for gap in ev['gaps'])
    assert any('/opt/legacy' in gap and 'unsupported lockfile version' in gap for gap in ev['gaps'])
    assert any('/srv/broken' in gap and 'no readable packages map' in gap for gap in ev['gaps'])
    assert any('1 malformed package record' in gap for gap in ev['gaps'])


def test_read_but_unsupported_projects_are_stored_not_failures(admin):
    add_host();t=now()
    assert store(report(t,[project(WEB,{},version=1)]))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['projects'][0]['status']=='unsupported'


def test_all_projects_inaccessible_is_a_failure_that_keeps_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[project(WEB,pad())]))
    attempt=store(report(t,[project(WEB,accessible=False),project('/opt',accessible=False,reason='symlink'),
                            project(API,accessible=False,source='node_modules/.package-lock.json',reason='no_lockfile')]))
    assert attempt=={'at':attempt['at'],'outcome':'failed','reason':'projects_inaccessible'}
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==ne.PROBE_FAILURES['projects_inaccessible']
    assert body['evidence']['collected_at']==t-60 and packages(body['evidence'])==[('host:opt-web','left-pad','1.3.0')]


def test_source_truncation_is_kept_when_normalize_sees_no_overflow(admin):
    add_host();t=now()
    store(report(t,[project(WEB,pad())],truncated=True))
    ev=admin.get(URL).json()['evidence']
    assert ev['truncated'] is True and ev['source_truncated'] is True
    assert any('more npm projects than it listed' in gap for gap in ev['gaps'])


def test_normalizer_truncation_is_reported_without_source_flag(admin,monkeypatch):
    add_host();t=now()
    monkeypatch.setattr(ne.inventory,'MAX_PACKAGES',1)
    store(report(t,[project(WEB,{**pad(),'node_modules/zzz':{'version':'1.0.0'}})]))
    ev=admin.get(URL).json()['evidence']
    assert ev['truncated'] is True and ev['source_truncated'] is False
    assert not any('than it listed' in gap for gap in ev['gaps'])
    assert any('incomplete' in gap for gap in ev['gaps'])


@pytest.mark.parametrize('raw',[
    None,[],'report',{'version':2,'collected_at':1,'projects':[]},{'version':True,'collected_at':1,'projects':[]},
    {'version':1,'collected_at':'1','projects':[]},{'version':1,'collected_at':1.5,'projects':[]},
    {'version':1,'collected_at':True,'projects':[]},{'version':1,'collected_at':0,'projects':[]},
    {'version':1,'collected_at':1,'projects':{}},{'version':1,'collected_at':1},
    {'version':1,'collected_at':1,'roots':[]},
])
def test_malformed_reports_are_failures(admin,raw):
    add_host()
    assert store(raw)['reason']=='malformed_output'
    assert admin.get(URL).json()['state']=='unavailable'


@pytest.mark.parametrize('projects',[[{}],[None],['host'],[{},None,7],
                                     [{'id':'x','scope':'host','path':'relative','source':'package-lock.json','accessible':True}],
                                     [{**project(WEB,pad()),'source':'yarn.lock'}],
                                     [project(WEB,pad()),project(WEB,pad('1.0.0'))]])
def test_listed_but_unattributable_projects_never_replace_verified_evidence(admin,monkeypatch,projects):
    add_host();t=now()
    store(report(t-60,[project(WEB,pad())]))
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t,projects))
    with Session() as s:worker.probe_npm_dependencies(s,s.get(Host,'npm-host'))
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['last_attempt']['reason']=='malformed_output'
    assert body['failure']==ne.PROBE_FAILURES['malformed_output']
    assert body['evidence']['collected_at']==t-60 and packages(body['evidence'])==[('host:opt-web','left-pad','1.3.0')]


def test_empty_and_partial_reports_still_store_after_prior_evidence(admin):
    add_host();t=now()
    store(report(t-60,[project(WEB,pad())]))
    assert store(report(t-30,[project(WEB,pad('1.3.1')),{}]))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert packages(ev)==[('host:opt-web','left-pad','1.3.1')] and ev['rejected']==1
    assert store(report(t))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and body['evidence']['components']==[]
    assert any('unknown, not absent' in gap for gap in body['evidence']['gaps'])


def test_future_report_is_rejected_and_skew_is_bounded(admin):
    add_host();t=now()
    assert store(report(t+3600),at=t)['reason']=='malformed_output'
    assert store(report(t+ne.FUTURE_SKEW),at=t)['outcome']=='stored'


def test_older_and_failed_collections_never_replace_newer_good_evidence(admin):
    add_host();t=now()
    store(report(t,[project(WEB,pad('1.3.0'))]))
    assert store(report(t-10,[project(WEB,pad('1.0.0'))]))['outcome']=='ignored_older'
    assert store(report(t,[project(WEB,pad('1.1.0'))]))['outcome']=='ignored_older'
    assert store({'probe_error':'timeout'})['outcome']=='failed'
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['failure']==ne.PROBE_FAILURES['timeout']
    assert packages(body['evidence'])==[('host:opt-web','left-pad','1.3.0')]
    assert store(report(t+1,[project(WEB,pad('1.3.1'))]))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='current' and packages(body['evidence'])==[('host:opt-web','left-pad','1.3.1')]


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
    with Session() as s:worker.probe_npm_dependencies(s,s.get(Host,'npm-host'))
    body=admin.get(URL).json()
    assert body['state']=='unavailable' and body['last_attempt']['reason']==reason
    assert body['failure']==ne.PROBE_FAILURES[reason]
    assert '198.51.100.7' not in str(body) and '/secret' not in str(body)


def test_worker_probe_uses_the_fixed_bridge_action(admin,monkeypatch):
    add_host();t=now();calls=[]
    def call(host,payload,timeout=None):
        calls.append((host.id,payload,timeout));return report(t,[project(WEB,pad())])
    monkeypatch.setattr(ssh,'call',call)
    with Session() as s:worker.probe_npm_dependencies(s,s.get(Host,'npm-host'))
    assert calls==[('npm-host',{'action':'npm-dependencies'},60)]
    assert admin.get(URL).json()['evidence']['components'][0]['name']=='left-pad'


def test_worker_probe_skips_inactive_servers(admin,monkeypatch):
    add_host()
    def inactive(*a,**k):raise host_lifecycle.Inactive('disabled')
    monkeypatch.setattr(ssh,'call',inactive)
    with Session() as s:worker.probe_npm_dependencies(s,s.get(Host,'npm-host'))
    assert admin.get(URL).json()['state']=='not_collected'


def test_worker_probe_storage_failure_is_audited_not_raised(admin,monkeypatch):
    from app.db import Audit
    add_host();t=now()
    monkeypatch.setattr(ssh,'call',lambda *a,**k:report(t))
    def broken(*a,**k):raise RuntimeError('db down')
    monkeypatch.setattr(ne,'store',broken)
    with Session() as s:worker.probe_npm_dependencies(s,s.get(Host,'npm-host'))
    with Session() as s:
        assert s.query(Audit).filter(Audit.action=='npm dependency inventory not stored').count()==1


def test_inventory_refresh_runs_the_npm_probe_after_python():
    import inspect
    source=inspect.getsource(worker.update_repos)
    assert source.index('probe_python_dependencies(s,h)')<source.index('probe_npm_dependencies(s,h)')


def test_end_to_end_bridge_report_round_trips(admin,tmp_path,monkeypatch):
    opt=tmp_path/'opt';prefix=tmp_path/'usr-local-lib';opt.mkdir();prefix.mkdir()
    monkeypatch.setattr(bridge,'NPMDEP_APP_ROOTS',(str(opt),str(tmp_path/'absent')))
    monkeypatch.setattr(bridge,'NPMDEP_GLOBAL_PREFIXES',(str(prefix),))
    lock(opt/'web',{'node_modules/left-pad':{'version':'1.3.0','integrity':INTEGRITY,
                                             'resolved':'https://user:token@registry.example/left-pad.tgz'}})
    hidden(prefix,{'node_modules/npm':{'version':'10.8.2'}})
    add_host()
    assert store(bridge.handle({'action':'npm-dependencies'}))['outcome']=='stored'
    ev=admin.get(URL).json()['evidence']
    assert sorted(c['purl'] for c in ev['components'])==['pkg:npm/left-pad@1.3.0','pkg:npm/npm@10.8.2']
    assert {p['path'].rsplit('/',1)[1]:p['source'] for p in ev['projects']}=={
        'web':'package-lock.json','usr-local-lib':'node_modules/.package-lock.json'}
    assert ev['rejected']==0 and ev['truncated'] is False and 'token' not in str(ev)


def test_read_roles_retained_hosts_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host(enabled=False)
    assert admin.get(URL).json()['state']=='not_collected'
    for role in ('viewer','operator'):
        reader=session_for(admin,role)
        assert reader.get(URL).status_code==200
        assert reader.post(URL,json={}).status_code==405
    with Session() as s:s.get(Host,'npm-host').deleted_at=time.time();s.commit()
    assert session_for(admin,'viewer').get(URL).status_code==403
    assert admin.get(URL).status_code==200
    assert admin.get('/api/hosts/missing/npm-dependencies').status_code==404


def test_new_table_is_additive_and_idempotent(admin):
    from sqlalchemy import inspect
    from app.db import engine,init
    HostNpmDependencies.__table__.drop(engine)
    init();init()
    assert 'host_npm_dependencies' in inspect(engine).get_table_names()
