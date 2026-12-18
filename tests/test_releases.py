import hashlib
import json
from pathlib import Path
import time
from types import SimpleNamespace
import uuid

import httpx
import pytest
from app import ai_runs,releases,worker,ssh
from app.db import Session,Host,Job,Setting
from app.security import seal,unseal
from target import release


def inventory(kind='debian',version='12',suite='bookworm'):
    return {'os':f'ID={kind}\nVERSION_ID="{version}"\n','architecture':'amd64','foreign_architectures':[],
            'machine_id':'a'*32,'status':'Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\nConffiles:\n /etc/nginx/nginx.conf '+hashlib.md5(b'old\n').hexdigest()+'\n\n',
            'keys':{},'files':{'/etc/apt/sources.list':f'deb https://deb.debian.org/debian {suite} main\n'}}

def ready_plan():
    inv=inventory()
    return {'format':1,'target':release.transition(inv),'runner_sha256':release.digest(Path(release.__file__).read_bytes()),
            'expires':time.time()+10000,'inventory_hash':release.fingerprint(inv),'blockers':[],
            'execution_files':{},'configs':[],'edits':[],'sources':{},'transaction':[],'custom_validation':False}

def saved(s,state='ready'):
    h=Host(id='release-host',name='Release fixture',address='192.0.2.10',fingerprint='fixture',baseline={'/usr/local/lib/mrpatchy/release.py':release.digest(Path(release.__file__).read_bytes())})
    row=releases.ReleasePlan(id=str(uuid.uuid4()),host_id=h.id,state=state)
    releases.store(row,ready_plan());s.add_all([h,row]);s.commit();return h,row

@pytest.mark.parametrize(('kind','version','expected'),[('debian','11','12'),('debian','12','13'),('ubuntu','22.04','24.04'),('ubuntu','24.04','26.04')])
def test_adjacent_stable_transitions(kind,version,expected):
    assert release.transition(inventory(kind,version))['version']==expected

@pytest.mark.parametrize('marker',['ID=raspbian','Package: raspberrypi-sys-mods\n','https://archive.raspberrypi.com/debian'])
def test_pi_derivatives_are_not_misidentified_as_debian(marker):
    inv=inventory()
    if marker.startswith('ID'):inv['os']=marker+'\nVERSION_ID=12'
    elif marker.startswith('Package'):inv['status']+=marker
    else:inv['files']['/etc/apt/sources.list']+='deb '+marker+' bookworm main\n'
    with pytest.raises(ValueError,match='new-image migration'):release.transition(inv)


def test_sources_transform_suites_disable_third_party_and_reject_pins():
    inv=inventory();inv['files']['/etc/apt/sources.list']+='deb https://vendor.example/repo bookworm main\n'
    inv['files']['/etc/apt/sources.list.d/security.sources']='Types: deb\nURIs: https://security.debian.org/debian-security\nSuites: bookworm-security\nComponents: main\n'
    files,disabled=releases.sources_for(inv,release.transition(inv))
    assert ' trixie main' in files['/etc/apt/sources.list']
    assert '# Mr Patchy release upgrade: deb https://vendor.example' in files['/etc/apt/sources.list']
    assert 'Suites: trixie-security' in files['/etc/apt/sources.list.d/security.sources']
    assert disabled==['https://vendor.example/repo']
    inv['files']['/etc/apt/preferences']='Package: *\nPin-Priority: 1001\n'
    with pytest.raises(ValueError,match='pinning'):releases.sources_for(inv,release.transition(inv))


def test_transaction_parser_normalizes_native_architecture():
    assert release.parse_transaction('Inst libfoo:arm64 [1] (2 Debian:13 [arm64])\nRemv obsolete [1]\n')==[
        {'action':'install','package':'libfoo','version':'2'},{'action':'remove','package':'obsolete','version':''}]


def test_plan_go_is_digest_bound_expiring_idempotent_and_admin_only(admin):
    with Session() as s:h,row=saved(s);url=f'/api/hosts/{h.id}/releases/{row.id}/decision';sha=row.digest;rid=row.id
    assert admin.post(url,json={'decision':'go','digest':'0'*64}).status_code==409
    result=admin.post(url,json={'decision':'go','digest':sha});assert result.status_code==200
    assert admin.post(url,json={'decision':'go','digest':sha}).json()==result.json()
    with Session() as s:
        row=s.get(releases.ReleasePlan,rid);assert row.state=='approved'
        assert s.get(Job,row.job_id).payload=={'plan_id':rid,'digest':sha,'_actor':'admin','_host_revision':h.lifecycle_revision}
        assert 'target' not in row.encrypted and json.loads(unseal(row.encrypted))['target']['version']=='13'
    # Role restrictions apply to both read-only plan contents and GO.
    from tests.test_operations import login_as
    login_as(admin,'release-reader','viewer')
    assert admin.get(f'/api/hosts/release-host/releases/{rid}').status_code==403
    assert admin.post(url,json={'decision':'go','digest':sha}).status_code==403

@pytest.mark.parametrize('reason',['expired','blocked','declined'])
def test_non_ready_plans_cannot_run(admin,reason):
    with Session() as s:
        h,row=saved(s,reason if reason!='expired' else 'ready')
        if reason=='expired':p=releases.body(row);p['expires']=0;releases.store(row,p);s.commit()
        rid=row.id;sha=row.digest
    assert admin.post(f'/api/hosts/release-host/releases/{rid}/decision',json={'decision':'go','digest':sha}).status_code==409


def test_no_go_never_creates_upgrade_job(admin):
    with Session() as s:h,row=saved(s);rid=row.id;sha=row.digest
    result=admin.post(f'/api/hosts/release-host/releases/{rid}/decision',json={'decision':'no-go','digest':sha})
    assert result.json()['state']=='declined'
    with Session() as s:assert not list(s.query(Job).all())


def test_start_checks_drift_before_detached_submission_and_never_replays(tmp_path,monkeypatch):
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'ROOT',tmp_path);calls=[]
    def atomic(path,data,*a):Path(path).write_bytes(data)
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(atomic=atomic,boot_id=lambda:'old',run=lambda cmd,**kw:calls.append(cmd)))
    monkeypatch.setattr(release,'check_drift',lambda plan:None)
    plan=ready_plan();req={'job_id':str(uuid.uuid4()),'plan':plan,'digest':release.digest(release.canonical(plan))}
    assert release.start(req)['state']=='accepted';assert release.start(req)['state']=='accepted'
    assert len(calls)==1 and calls[0][0]=='systemd-run'
    req['digest']='0'*64
    with pytest.raises(ValueError,match='digest mismatch'):release.start(req)


def test_target_rejects_stale_config_and_inventory(monkeypatch,tmp_path):
    inv=inventory();plan=ready_plan()
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(handle=lambda req:inv))
    release.check_drift(plan)
    inv['status']+='Package: newly-installed\n'
    with pytest.raises(ValueError,match='inventory'):release.check_drift(plan)


def test_rollback_intent_is_saved_before_hook_and_cannot_repeat(tmp_path,monkeypatch):
    monkeypatch.setattr(release,'ROOT',tmp_path);identifier=str(uuid.uuid4());folder=release.directory(identifier)
    monkeypatch.setattr(release,'execution_files',lambda:{})
    (folder/'plan.json').write_text(json.dumps(ready_plan()))
    state={'state':'upgrading','snapshot':'42','job':identifier};(folder/'state.json').write_text(json.dumps(state));calls=[]
    def hook(*args):
        calls.append(args);assert release.read_state(identifier)['rollback_attempted']
        raise RuntimeError('ambiguous snapshot response')
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(atomic=lambda p,d:Path(p).write_bytes(d),recovery_hook=hook))
    with pytest.raises(RuntimeError):release.rollback(identifier)
    with pytest.raises(ValueError,match='already attempted'):release.rollback(identifier)
    assert len(calls)==1


def test_central_resumes_reverted_rollback_receipt_without_restarting_upgrade(admin,monkeypatch):
    with Session() as s:
        h,row=saved(s,'running');job=Job(id=str(uuid.uuid4()),host_id=h.id,action='release-upgrade',state='running',payload={'plan_id':row.id,'digest':row.digest},output=json.dumps({'state':'rollback_reboot_pending','boot_before':'old','digest':row.digest}))
        s.add(job);s.commit();calls=[]
        def call(host,req,**kwargs):
            calls.append(req['action'])
            if req['action']=='recovery-status':return {'boot_id':'restored'}
            if req['action']=='release-restored':return {'state':'rolled_back'}
            raise AssertionError(req)
        monkeypatch.setattr(ssh,'call',call)
        assert releases.execute(s,h,job)['outcome']=='rolled_back'
        assert calls==['recovery-status','release-restored']
        assert job.payload['_release_receipt']['state']=='rolled_back'


def test_missing_previously_accepted_receipt_never_replays(admin,monkeypatch):
    with Session() as s:
        h,row=saved(s,'running');job=Job(id=str(uuid.uuid4()),host_id=h.id,action='release-upgrade',state='running',payload={'plan_id':row.id,'digest':row.digest},output='{"state":"accepted"}')
        s.add(job);s.commit();calls=[]
        monkeypatch.setattr(ssh,'call',lambda h,r,**kw:calls.append(r['action']) or {'state':'absent'})
        with pytest.raises(RuntimeError,match='refusing to replay'):releases.execute(s,h,job)
        assert calls==['release-status']


def test_ai_blocks_secrets_before_api_call(admin,monkeypatch):
    with Session() as s:
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        s.add(Setting(key='config',value={'ai_enabled':True,'ai_model':'configured-model'}));s.commit()
        monkeypatch.setattr(releases.ai.transport,'post',lambda *a,**k:pytest.fail('secret reached API'))
        with pytest.raises(ValueError,match='Potential secret'):releases.ai_review(s,{},'/etc/test.conf','password=secret','vendor','')


def test_old_bridge_is_upgraded_before_release_runner_deployment(monkeypatch):
    calls=[]
    def call(host,payload,**kwargs):
        calls.append(payload)
        result={key:payload[key] for key in ('bridge_sha256','unit_sha256')};result['deployed']=payload['sha256']
        if len(calls)>1:result.update(release_sha256=payload['release_sha256'],rpm_sha256=payload['rpm_sha256'])
        return result
    monkeypatch.setattr(ssh,'call',call)
    assert ssh.deploy(None)['release_sha256'] and len(calls)==2

@pytest.mark.parametrize('fail',[False,True])
def test_detached_runner_sequences_snapshot_upgrade_configuration_reboot_and_rollback(tmp_path,monkeypatch,fail):
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'ROOT',tmp_path)
    monkeypatch.setattr(release,'SERVICE_POLICY_PATH',tmp_path/'policy-rc.d')
    osfile=tmp_path/'os-release';osfile.write_text('ID=debian\nVERSION_ID="13"\n');monkeypatch.setattr(release,'OS_RELEASE',osfile)
    identifier=str(uuid.uuid4());folder=release.directory(identifier);plan=ready_plan()
    plan['transaction']=[{'action':'install','package':'nginx','version':'2'}]
    (folder/'plan.json').write_text(json.dumps(plan));(folder/'state.json').write_text(json.dumps({'state':'accepted','job':identifier,'digest':release.digest(release.canonical(plan))}))
    calls=[];phases=[]
    status=tmp_path/'status';status.write_text(inventory()['status']);monkeypatch.setattr(release,'STATUS_PATH',status)
    extended=tmp_path/'extended_states';extended.write_text('Package: nginx\nAuto-Installed: 1\n\n');monkeypatch.setattr(release,'EXTENDED_STATES_PATH',extended)
    def atomic(path,data,*args):
        Path(path).write_bytes(data)
        if Path(path).name=='state.json':phases.append(json.loads(data)['state'])
    def hook(action,value):
        if action=='rollback':assert not (tmp_path/'policy-rc.d').exists()
        calls.append(action)
        return {'snapshot':'42'} if action=='snapshot' else {'reboot_required':True}
    def run(cmd,**kw):
        if cmd[0]=='systemd-run':assert not (tmp_path/'policy-rc.d').exists()
        calls.append(cmd);return ''
    def bounded(*args,**kw):
        return (('Inst nginx [1] (2 Debian:13 [amd64])\n' if 'Version: 1\n' in status.read_text() else ''),'')
    stub=SimpleNamespace(atomic=atomic,run=run,bounded=bounded,boot_id=lambda:'old',recovery_hook=hook)
    monkeypatch.setattr(release,'bridge',lambda:stub)
    monkeypatch.setattr(release,'inspection',lambda:{'blockers':[]})
    monkeypatch.setattr(release,'check_drift',lambda p:None)
    def command(cmd,*args):
        assert (tmp_path/'policy-rc.d').read_bytes()==release.SERVICE_POLICY
        calls.append(cmd)
        if fail:raise RuntimeError('simulated package failure')
        if 'install' in cmd:status.write_text(inventory()['status'].replace('Version: 1','Version: 2'))
    monkeypatch.setattr(release,'command',command)
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert state['state']==('rollback_reboot_pending' if fail else 'reboot_pending')
    assert phases[:2]==['snapshotting','upgrading']
    assert not (tmp_path/'policy-rc.d').exists()
    assert calls[0]=='snapshot'
    if fail:assert calls.count('rollback')==1
    else:assert any(isinstance(c,list) and 'nginx=2' in c for c in calls)
    with pytest.raises(RuntimeError,match='replay'):release.run_upgrade(identifier)


def test_package_defaults_are_read_from_deb_without_extracting_paths(tmp_path,monkeypatch):
    import shutil,subprocess
    if not shutil.which('dpkg-deb'):pytest.skip('dpkg-deb required')
    package=tmp_path/'pkg';(package/'DEBIAN').mkdir(parents=True);(package/'etc/nginx').mkdir(parents=True)
    # dpkg-deb rejects control dirs outside 0755..0775, so do not depend on the ambient umask.
    for directory in (package,package/'DEBIAN',package/'etc',package/'etc/nginx'):directory.chmod(0o755)
    (package/'DEBIAN/control').write_text('Package: nginx\nVersion: 2\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n')
    (package/'etc/nginx/nginx.conf').write_text('vendor defaults\n')
    deb=tmp_path/'fixture.deb';subprocess.run(['dpkg-deb','--build',str(package),str(deb)],check=True,capture_output=True)
    from app import process
    original=process.bounded
    def download(args,**kwargs):
        if args[0]=='apt-get':shutil.copy2(deb,Path(kwargs['cwd'])/'fixture.deb');return ('','')
        return original(args,**kwargs)
    monkeypatch.setattr(process,'bounded',download)
    monkeypatch.setattr(releases.apt,'run',lambda *a:'Package: nginx\nVersion: 2\nSize: '+str(deb.stat().st_size)+'\n')
    root=tmp_path/'apt';root.mkdir()
    result=releases.vendor_files(root,root/'apt.conf','nginx','2',['/etc/nginx/nginx.conf'])
    assert result['/etc/nginx/nginx.conf']=='vendor defaults\n'
    assert not list((root/'review-download').glob('*.deb'))


@pytest.mark.parametrize('provider_result', [
    'success', 'save_failed', 'invalid', 'refusal', 'token_limit', 'other_incomplete',
])
def test_planner_freezes_ai_diff_and_configuration_hashes(admin,monkeypatch,tmp_path,provider_result):
    inv=inventory();content='old\n';sha=release.digest(content.encode());target=release.transition(inv)
    inspect={'inventory':inv,'fingerprint':release.fingerprint(inv),'target':target,'blockers':[],
             'custom_validator':True,'execution_files':{},'services':['nginx.service'],'runner_sha256':release.digest(Path(release.__file__).read_bytes())}
    with Session() as s:
        h,row=saved(s,'planning')
        monkeypatch.setattr(releases.apt,'DATA',tmp_path)
        monkeypatch.setattr(releases,'simulate',lambda *a:(tmp_path,tmp_path/'apt.conf',{'/etc/apt/sources.list':'deb https://deb.debian.org/debian trixie main\n'},[],[{'action':'install','package':'nginx','version':'2'}]))
        monkeypatch.setattr(releases,'vendor_files',lambda *a:{'/etc/nginx/nginx.conf':'vendor\n'})
        provider_only_text = 'private refusal /srv/provider-only-marker'
        s.merge(Setting(key='config', value={'ai_enabled':True, 'ai_model':'fixture-model'}))
        s.merge(Setting(key='openai_key', value={'encrypted':seal('fixture-key')}))
        s.commit()
        if provider_result in ('success', 'save_failed', 'invalid'):
            result = {'content':'merged\n','reason':'Preserve local intent with new syntax','blockers':[]}
            if provider_result == 'invalid':
                result.pop('reason')
            response = {'status':'completed','output':[{'content':[
                {'type':'output_text','text':json.dumps(result)}]}]}
        elif provider_result == 'refusal':
            response = {'status':'completed','output':[{'content':[
                {'type':'refusal','refusal':provider_only_text}]}]}
        else:
            reason = 'max_output_tokens' if provider_result == 'token_limit' else 'other'
            response = {'status':'incomplete','incomplete_details':{'reason':reason}}
        monkeypatch.setattr(releases.ai.transport,'post',lambda *a,**k:
            httpx.Response(200,json=response,request=httpx.Request('POST',releases.ai.URL)))
        if provider_result == 'save_failed':
            original_store = releases.store

            def fail_review_checkpoint(plan_row, contents):
                if contents.get('review_progress', {}).get('results'):
                    raise RuntimeError('fixture persistence failure')
                return original_store(plan_row, contents)

            monkeypatch.setattr(releases, 'store', fail_review_checkpoint)

        def call(host,req,**kw):
            if req['action']=='release-inspect':return inspect
            assert req['action']=='release-configs'
            return {'configs':{'/etc/nginx/nginx.conf':{'package':'nginx','content':content,'sha256':sha,'uid':0,'gid':0,'mode':0o644}}}
        monkeypatch.setattr(ssh,'call',call)
        outcome = releases.build(s,h,row.id)
        plan=releases.body(row)
        run = s.query(ai_runs.AIRun).filter_by(purpose='release_configuration', subject=row.id).one()
        assert run.calls == 1
        assert s.query(ai_runs.AICall).filter_by(run_id=run.id).count() == 1
        timings = s.query(ai_runs.AIEvent).filter_by(run_id=run.id, stage='timing_result_persistence').all()
        expected = {'success':'complete', 'save_failed':'error'}.get(provider_result)
        if expected:
            assert len(timings) == 1
            [timing] = timings
            assert timing.message.startswith('result persistence: ')
            assert timing.message.endswith(f'; outcome={expected}')
        else:
            assert timings == []
        if provider_result == 'save_failed':
            assert outcome['state'] == row.state == 'blocked'
            assert run.state == 'error'
            assert 'fixture persistence failure' not in run.message
            assert 'review_progress' not in plan
            return
        if provider_result != 'success':
            assert outcome['state'] == row.state == 'blocked'
            assert plan['edits'] == [] and plan['reviews'] == []
            assert 'review_progress' not in plan
            [blocker] = plan['blockers']
            assert outcome['blockers'] == [blocker]
            assert run.state == 'error'
            if provider_result == 'invalid':
                assert blocker == 'Invalid AI configuration response'
                return
            assert run.message == blocker
            failed = s.query(ai_runs.AIEvent).filter_by(run_id=run.id,stage='failed').one()
            assert failed.message == blocker and provider_only_text not in blocker
            if provider_result == 'other_incomplete':
                assert blocker == ('OpenAI did not complete the structured response. '
                                   'No partial assessment was accepted; retry or review the model configuration.')
            else:
                assert 'No configuration review was accepted.' in blocker
                assert 'may be billed' in blocker and 'manually' in blocker
                reason = 'model refused' if provider_result == 'refusal' else 'response token budget'
                assert reason in blocker
            return
        assert outcome['state']=='ready' and run.state == 'complete'
        assert plan['edits'][0]['after']=='merged\n'
        assert '-old\n+merged\n' in plan['edits'][0]['diff']
        assert plan['configs'][0]['sha256']==sha
        assert plan['services']==['nginx.service']
        assert plan['custom_validation'] is True
        assert row.digest==release.digest(release.canonical(plan))


@pytest.mark.parametrize('change_completed_evidence,exhaust',[(False,False),(True,False),(False,True)])
def test_release_plan_deferral_resumes_only_exact_completed_reviews(admin,monkeypatch,tmp_path,change_completed_evidence,exhaust):
    first='/etc/nginx/one.conf';second='/etc/nginx/two.conf'
    inv=inventory();inv['status']='Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\nConffiles:\n'
    for path,content in ((first,'old one\n'),(second,'old two\n')):
        inv['status']+=f' {path} {hashlib.md5(content.encode()).hexdigest()}\n'
    inv['status']+='\n'
    target=release.transition(inv)
    inspection={'inventory':inv,'fingerprint':release.fingerprint(inv),'target':target,'blockers':[],
        'custom_validator':True,'execution_files':{},'services':['nginx.service'],
        'runner_sha256':release.digest(Path(release.__file__).read_bytes())}
    configs={path:{'package':'nginx','content':content,'sha256':release.digest(content.encode()),
        'uid':0,'gid':0,'mode':0o644} for path,content in ((first,'old one\n'),(second,'old two\n'))}
    monkeypatch.setattr(releases.apt,'DATA',tmp_path)
    monkeypatch.setattr(releases,'simulate',lambda *a:(tmp_path,tmp_path/'apt.conf',
        {'/etc/apt/sources.list':'deb https://deb.debian.org/debian trixie main\n'},[],
        [{'action':'install','package':'nginx','version':'2'}]))
    monkeypatch.setattr(releases,'vendor_files',lambda *a:{first:'vendor one\n',second:'vendor two\n'})
    monkeypatch.setattr(ssh,'call',lambda host,request,**kw: inspection if request['action']=='release-inspect'
        else {'configs':configs} if request['action']=='release-configs' else pytest.fail(request['action']))
    calls=[]
    request = releases.ai.request

    def defer_second_once(payload, *args, **kwargs):
        path = json.loads(payload['input'])['path']
        calls.append(path)
        if calls == [first, second]:
            raise releases.ai.AIError('Daily cap reached.', policy_wait=True, retry_after=90)
        if exhaust and path==second:
            raise releases.ai.AIError('Provider timeout.',transient=True,retry_after=60)
        return request(payload, *args, **kwargs)

    def provider(url, **kwargs):
        current = json.loads(kwargs['json']['input'])['current']
        result = {'content':current+'planned\n','reason':'Preserve the local setting','blockers':[]}
        return httpx.Response(200, json={'status':'completed','output':[{'content':[
            {'type':'output_text','text':json.dumps(result)}]}]}, request=httpx.Request('POST', url))

    monkeypatch.setattr(releases.ai,'request',defer_second_once)
    monkeypatch.setattr(releases.ai.transport,'post',provider)
    with Session() as session:
        host=Host(id='release-resume-host',name='Release resume host',address='192.0.2.40',fingerprint='fixture')
        row=releases.ReleasePlan(id=str(uuid.uuid4()),host_id=host.id)
        job=Job(id=str(uuid.uuid4()),host_id=host.id,action='release-plan',payload={'plan_id':row.id})
        session.merge(Setting(key='config', value={'ai_enabled':True, 'ai_model':'fixture-model', 'ai_control_mode':'unthrottled'}))
        session.merge(Setting(key='openai_key', value={'encrypted':seal('fixture-key')}))
        row.job_id=job.id;session.add_all([host,row,job]);session.commit();job_id=job.id;plan_id=row.id
    worker.execute(job_id)
    with Session() as session:
        job=session.get(Job,job_id);row=session.get(releases.ReleasePlan,plan_id);partial=releases.body(row)
        assert job.state=='queued' and 89<=job.next_at-time.time()<=90 and job.payload['_ai_deferred'] is True
        assert row.state=='planning' and list(partial['review_progress']['results'])==[first]
        assert [review['path'] for review in partial['reviews']]==[first]
        assert ai_runs.status(session)['plan_deferred']==1
        job.next_at=0;session.commit()
    if exhaust:
        from app import ai_retry
        for attempt in range(1,ai_retry.MAX_ATTEMPTS+1):
            worker.execute(job_id)
            with Session() as session:
                job=session.get(Job,job_id);row=session.get(releases.ReleasePlan,plan_id)
                assert calls==[first]+[second]*(attempt+1)  # Includes the initial cap wait.
                if attempt<ai_retry.MAX_ATTEMPTS:
                    assert job.state=='queued' and row.state=='planning'
                    job.next_at=0;session.commit()
                else:
                    assert job.state==row.state=='failed' and job.next_at==0
                    assert '_ai_deferred' not in job.payload
                    assert 'sent and billed' in row.error and row.error in job.output
                    assert ai_runs.status(session)['plan_deferred']==0
        return
    if change_completed_evidence:
        configs[first]={**configs[first],'content':'changed one\n','sha256':release.digest(b'changed one\n')}
    worker.execute(job_id)
    with Session() as session:
        job=session.get(Job,job_id);row=session.get(releases.ReleasePlan,plan_id);plan=releases.body(row)
        assert job.state=='complete' and '_ai_deferred' not in job.payload
        assert row.state=='ready' and 'review_progress' not in plan
        assert [review['path'] for review in plan['reviews']]==[first,second]
        run_ids = session.query(ai_runs.AIRun.id).filter_by(purpose='release_configuration', subject=plan_id)
        timings = session.query(ai_runs.AIEvent).filter(
            ai_runs.AIEvent.run_id.in_(run_ids), ai_runs.AIEvent.stage=='timing_result_persistence').all()
        assert len(timings) == (3 if change_completed_evidence else 2)
        assert all(timing.message.endswith('; outcome=complete') for timing in timings)
        assert session.query(ai_runs.AICall).filter(ai_runs.AICall.run_id.in_(run_ids)).count() == len(timings)
    assert calls==([first,second,first,second] if change_completed_evidence else [first,second,second])


def test_service_recovery_ignores_transient_login_sessions():
    output='nginx.service loaded active running Web server\nuser@1000.service loaded active running User manager\nssh@old-connection.service loaded active running SSH session\nssh.service loaded active running SSH daemon\nmrpatchy-release-job.service loaded active running Release runner\n'
    assert release.service_inventory(output)==['nginx.service','ssh.service']

@pytest.mark.parametrize('secret',['db_password = secret','client_secret: secret','api_key="secret"','DATABASE_URL=https://user:secret@example.test/db','"access_token": "secret"'])
def test_ai_blocks_compound_credentials_and_url_passwords(admin,monkeypatch,secret):
    from app.security import seal
    with Session() as s:
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        s.add(Setting(key='config',value={'ai_enabled':True,'ai_model':'configured-model'}));s.commit()
        monkeypatch.setattr(releases.ai.transport,'post',lambda *a,**k:pytest.fail('secret reached API'))
        with pytest.raises(ValueError,match='Potential secret'):releases.ai_review(s,{},'/etc/test.conf',secret,'vendor','')


def release_job(s):
    h,row=saved(s,'running')
    job=Job(id=str(uuid.uuid4()),host_id=h.id,action='release-upgrade',state='running',payload={'plan_id':row.id,'digest':row.digest})
    s.add(job);s.commit();return h,row,job


def test_release_retries_disconnect_and_ambiguous_start_without_replaying(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[];statuses=iter([OSError('rebooting'),{'state':'absent'},{'state':'complete','digest':row.digest,'job':job.id}])
        def call(host,req,**kw):
            calls.append(req['action'])
            if req['action']=='release-start':raise OSError('reply lost after acceptance')
            assert req['action']=='release-status'
            result=next(statuses)
            if isinstance(result,Exception):raise result
            return result
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        assert releases.execute(s,h,job)['outcome']=='complete'
        assert calls.count('release-start')==1
        assert job.payload['_release_submitted'] is True
        assert job.payload['_release_receipt']['state']=='complete'


def test_lost_submission_without_receipt_is_never_replayed(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);job.payload={**job.payload,'_release_submitted':True};s.commit()
        calls=[];monkeypatch.setattr(ssh,'call',lambda h,r,**kw:calls.append(r['action']) or {'state':'absent'})
        with pytest.raises(RuntimeError,match='refusing to replay'):releases.execute(s,h,job)
        assert calls==['release-status']


@pytest.mark.parametrize('receipt',[{'state':'complete'},{'state':'complete','digest':'0'*64},{'state':'nonsense'}])
def test_release_does_not_accept_unbound_or_unknown_receipts(admin,monkeypatch,receipt):
    with Session() as s:
        h,row,job=release_job(s)
        monkeypatch.setattr(ssh,'call',lambda *a,**kw:receipt)
        with pytest.raises(ValueError,match='receipt mismatch'):releases.execute(s,h,job)
        assert row.state!='complete'


def test_restart_keeps_expired_recovery_deadline_and_rejects_wrong_restored_system(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        job.output='display log is deliberately not JSON'
        job.payload={**job.payload,'_release_receipt':{'state':'rollback_reboot_pending','digest':row.digest,'boot_before':'old'},
                     '_release_health':{'key':'rollback_reboot_pending:old','deadline':time.time()-1}}
        s.commit();calls=[]
        def call(h,req,**kw):
            calls.append(req['action'])
            if req['action']=='recovery-status':return {'boot_id':'new'}
            assert req['action']=='release-restored'
            raise ValueError('Target still has upgraded packages')
        monkeypatch.setattr(ssh,'call',call)
        with pytest.raises(RuntimeError,match='original-system verification failed'):releases.execute(s,h,job)
        assert calls==['recovery-status','release-restored']
        assert job.payload['_release_health']['deadline']<time.time()


def test_rollback_intent_survives_lost_response(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        job.payload={**job.payload,'_release_health':{'key':'reboot_pending:old','deadline':time.time()-1}};s.commit()
        def call(h,req,**kw):
            action=req['action'];calls.append(action)
            if action=='release-status':return {'state':'reboot_pending','digest':row.digest,'boot_before':'old'}
            if action=='release-verify':raise ValueError('service unhealthy')
            if action=='recovery-status':return {'boot_id':'restored' if 'release-rollback' in calls else 'upgraded'}
            if action=='release-rollback':
                assert job.payload['_release_receipt']['state']=='rollback_reboot_pending'
                raise OSError('connection closed by reboot')
            assert action=='release-restored';return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call)
        assert releases.execute(s,h,job)['outcome']=='rolled_back'
        assert calls.count('release-rollback')==1 and calls.count('release-status')==1


def test_restored_checks_original_inventory_and_services_without_journal(monkeypatch):
    inv=inventory();plan=ready_plan();plan['expires']=0;plan['services']=['nginx.service']
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(
        handle=lambda req:inv if req['action']=='inventory' else {'collector_active':True,'failed_units':''},
        run=lambda cmd,**kw:'active' if cmd[0]=='systemctl' else '',boot_id=lambda:'restored'))
    assert release.restored(plan)['state']=='rolled_back'
    inv['os']='ID=debian\nVERSION_ID=13\n'
    with pytest.raises(ValueError,match='inventory'):release.restored(plan)


def test_service_guard_refuses_foreign_replacement(tmp_path,monkeypatch):
    policy=tmp_path/'policy';policy.write_bytes(b'#!/bin/sh\nexit 0\n');monkeypatch.setattr(release,'SERVICE_POLICY_PATH',policy)
    with pytest.raises(ValueError,match='guard changed'):release.remove_service_guard()
    assert policy.read_bytes()==b'#!/bin/sh\nexit 0\n'
    policy.write_bytes(release.SERVICE_POLICY);release.remove_service_guard();assert not policy.exists()


def test_reboot_timer_names_are_distinct(tmp_path,monkeypatch):
    calls=[]
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(atomic=lambda p,d:Path(p).write_bytes(d),boot_id=lambda:'old',run=lambda cmd,**kw:calls.append(cmd)))
    state={'job':str(uuid.uuid4())}
    release.schedule(tmp_path,state);release.schedule(tmp_path,state,True)
    assert calls[0][1]!=calls[1][1]


def test_changed_recovery_hook_invalidates_approval(monkeypatch):
    plan=ready_plan();monkeypatch.setattr(release,'execution_files',lambda:{'rollback':{'sha256':'new'}})
    with pytest.raises(ValueError,match='hook changed'):release.validate_plan(plan)


def test_debian_stages_preserve_dependency_flags_and_exact_versions(tmp_path,monkeypatch):
    status=tmp_path/'status';extended=tmp_path/'extended';status.write_text('Package: app\nStatus: install ok installed\nVersion: 1\n\nPackage: libold\nStatus: install ok installed\nVersion: 1\n\n')
    extended.write_text('Package: libold\nAuto-Installed: 1\n\n')
    monkeypatch.setattr(release,'STATUS_PATH',status);monkeypatch.setattr(release,'EXTENDED_STATES_PATH',extended)
    transaction=[{'action':'install','package':'app','version':'2'},{'action':'install','package':'libnew','version':'1'}]
    answers=iter(['Inst app [1] (2 Debian [amd64])\n','Inst app [1] (2 Debian [amd64])\n','Inst libnew (1 Debian [amd64])\n']);calls=[]
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(bounded=lambda *a,**kw:(next(answers),'')))
    def command(cmd,*args):
        calls.append(cmd)
        if '--no-remove' in cmd:status.write_text(status.read_text().replace('Version: 1','Version: 2',1))
        elif cmd[0]=='apt-get':status.write_text(status.read_text()+'Package: libnew\nStatus: install ok installed\nVersion: 1\n\n')
    monkeypatch.setattr(release,'command',command)
    release.debian_transaction(transaction,tmp_path)
    assert '--no-remove' in calls[0] and 'app=2' in calls[0]
    assert calls[-1]==['apt-mark','auto','--','libnew','libold']
    assert 'app' not in calls[-1]


def test_debian_minimal_stage_cannot_exceed_approval(tmp_path,monkeypatch):
    status=tmp_path/'status';status.write_text('');monkeypatch.setattr(release,'STATUS_PATH',status)
    monkeypatch.setattr(release,'EXTENDED_STATES_PATH',tmp_path/'absent')
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(bounded=lambda *a,**kw:('Inst unexpected (1 Debian [amd64])\n','')))
    monkeypatch.setattr(release,'command',lambda *a:pytest.fail('unapproved transaction executed'))
    with pytest.raises(ValueError,match='exceeds'):release.debian_transaction([],tmp_path)


def test_mysql_failed_lock_acquisition_closes_connection_and_releases_local_lock(monkeypatch):
    from app import coordination
    closed=[]
    def fail(*a,**kw):raise RuntimeError('database disconnected')
    connection=SimpleNamespace(execute=fail,close=lambda:closed.append(True))
    monkeypatch.setattr(coordination,'lock_engine',SimpleNamespace(url=SimpleNamespace(database='test'),dialect=SimpleNamespace(name='mysql'),connect=lambda:connection))
    lock=coordination.Lock('test')
    with pytest.raises(RuntimeError,match='disconnected'):lock.acquire()
    assert closed==[True] and lock.resource is None
    assert lock.local.acquire(False);lock.local.release()


def test_recovery_quarantine_creates_alert_and_reconciliation_resolves_it(admin):
    from app.operations import collect_alerts,Alert
    with Session() as s:
        h,row,job=release_job(s);job.state='recovery_required';s.commit();jid=job.id
    collect_alerts()
    with Session() as s:
        alert=s.query(Alert).filter_by(kind='recovery').one();assert alert.state=='open' and jid in alert.message
        s.get(Job,jid).state='interrupted';s.commit()
    collect_alerts()
    with Session() as s:assert s.query(Alert).filter_by(kind='recovery').one().state=='resolved'


@pytest.mark.parametrize('rebooted',[False,True])
def test_post_upgrade_rollback_handles_disappeared_normal_timer(tmp_path,monkeypatch,rebooted):
    monkeypatch.setattr(release,'ROOT',tmp_path);monkeypatch.setattr(release,'execution_files',lambda:{})
    identifier=str(uuid.uuid4());folder=release.directory(identifier);calls=[]
    (folder/'plan.json').write_text(json.dumps(ready_plan()))
    (folder/'state.json').write_text(json.dumps({'state':'reboot_pending','job':identifier,'boot_before':'old','snapshot':'42'}))
    def run(cmd,**kw):
        calls.append(cmd)
        if cmd[:2]==['systemctl','stop']:pytest.fail('cannot stop a nonexistent timer')
        return ''
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(atomic=lambda p,d:Path(p).write_bytes(d),run=run,
        boot_id=lambda:'new' if rebooted else 'old',recovery_hook=lambda *a:{'reboot_required':True}))
    assert release.rollback(identifier)['state']=='rollback_reboot_pending'
    assert any(cmd[0]=='systemd-run' and 'rollback-reboot' in cmd[1] for cmd in calls)


def test_clean_start_refusal_reports_target_reason_and_fails_without_recovery_hold(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        def call(host,req,**kw):
            calls.append(req['action'])
            if req['action']=='release-start':raise ssh.RemoteFailure('Release plan expired')
            return {'state':'absent'}
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        with pytest.raises(releases.Refused,match='Release plan expired'):releases.execute(s,h,job)
        assert calls==['release-status','release-start','release-status']
        assert '_release_submitted' not in job.payload


def test_rollback_refusal_is_reported_immediately(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);job.payload={**job.payload,'_release_submitted':True,'_release_health':{'key':'reboot_pending:b1','deadline':0}};s.commit()
        def call(host,req,**kw):
            a=req['action']
            if a=='release-status':return {'state':'reboot_pending','digest':row.digest,'job':job.id,'boot_before':'b1'}
            if a=='release-verify':raise OSError('down')
            if a=='recovery-status':return {'boot_id':'b1'}
            raise ssh.RemoteFailure('Rollback unavailable or already attempted')
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        with pytest.raises(RuntimeError,match='Rollback unavailable'):releases.execute(s,h,job)


def test_expired_plan_is_refused_centrally_before_release_start(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        plan=releases.body(row);plan['expires']=time.time()-1;releases.store(row,plan);s.commit()
        job.payload={**job.payload,'digest':row.digest};s.commit()
        def call(host,req,**kw):
            calls.append(req['action']);return {'state':'absent'}
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        with pytest.raises(releases.Refused,match='expired'):releases.execute(s,h,job)
        assert calls==['release-status'] and '_release_submitted' not in job.payload


def test_resume_after_observation_window_still_reads_the_receipt(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        job.payload={**job.payload,'_release_started':time.time()-5*3600,'_release_submitted':True};s.commit()
        def call(host,req,**kw):
            calls.append(req['action']);return {'state':'complete','digest':row.digest,'job':job.id}
        monkeypatch.setattr(ssh,'call',call)
        assert releases.execute(s,h,job)['outcome']=='complete' and calls==['release-status']


def test_expired_window_with_unfinished_receipt_does_not_act_on_target(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        job.payload={**job.payload,'_release_started':time.time()-5*3600,'_release_submitted':True};s.commit()
        def call(host,req,**kw):
            calls.append(req['action']);return {'state':'upgrading','digest':row.digest,'job':job.id}
        monkeypatch.setattr(ssh,'call',call)
        with pytest.raises(RuntimeError,match='four-hour'):releases.execute(s,h,job)
        assert calls==['release-status']


def test_no_reboot_rollback_with_lost_reply_is_seen_in_the_receipt(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        saved_receipt={'state':'rollback_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'b1','rollback_attempted':True}
        job.payload={**job.payload,'_release_submitted':True,'_release_receipt':saved_receipt,'_release_health':{'key':'rollback_reboot_pending:b1','deadline':time.time()+900}};s.commit()
        def call(host,req,**kw):
            a=req['action'];calls.append(a)
            if a=='recovery-status':return {'boot_id':'b1'}
            if a=='release-status':return {'state':'rolled_back','digest':row.digest,'job':job.id}
            return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        assert releases.execute(s,h,job)['outcome']=='rolled_back'
        assert 'release-status' in calls and 'release-rollback' not in calls


@pytest.mark.parametrize('target',['rolled_back','complete'])
def test_resume_after_window_with_saved_rollback_receipt_reads_target_once(admin,monkeypatch,target):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        saved_receipt={'state':'rollback_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'b1','rollback_attempted':True}
        job.payload={**job.payload,'_release_started':time.time()-5*3600,'_release_submitted':True,'_release_receipt':saved_receipt};s.commit()
        def call(host,req,**kw):
            a=req['action'];calls.append(a)
            if a=='recovery-status':return {'boot_id':'b1'}
            if a=='release-status':return {'state':target,'digest':row.digest,'job':job.id}
            if a=='release-restored':return {'state':'rolled_back'}
            raise AssertionError(req)
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        assert releases.execute(s,h,job)['outcome']==target
        assert calls[0]=='release-status'
        assert not {'release-verify','release-rollback','release-start'}&set(calls)


def test_resume_after_window_with_saved_rollback_receipt_unfinished_takes_no_action(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        saved_receipt={'state':'rollback_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'b1','rollback_attempted':True}
        job.payload={**job.payload,'_release_started':time.time()-5*3600,'_release_submitted':True,'_release_receipt':saved_receipt};s.commit()
        def call(host,req,**kw):
            calls.append(req['action'])
            if req['action']=='release-status':return {'state':'absent'}
            raise AssertionError(req)
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        with pytest.raises(RuntimeError,match='four-hour'):releases.execute(s,h,job)
        assert calls==['release-status']


# Pending work on the installed release as reviewed plan steps (#3197).
UPDATES=[{'action':'install','package':'libssl3','version':'3.0.2-0ubuntu1.20'},{'action':'install','package':'openssl','version':'3.0.2-0ubuntu1.20'}]

def prerequisite_plan(steps):
    plan=ready_plan();plan['prerequisites']=steps;return plan

def test_prerequisites_accept_only_the_reviewed_shapes():
    assert release.prerequisites(ready_plan())==([],False)
    assert release.prerequisites(prerequisite_plan([{'step':'reboot'}]))==([],True)
    assert release.prerequisites(prerequisite_plan([{'step':'updates','packages':UPDATES},{'step':'reboot'}]))==(UPDATES,True)
    row=UPDATES[0]
    for steps in (
            'reboot',[None],[{'step':'updates','packages':UPDATES}],[{'step':'reboot'},{'step':'updates','packages':UPDATES}],
            [{'step':'reboot'},{'step':'reboot'}],[{'step':'reboot','command':'id'}],[{'step':'shell'}],
            [{'step':'updates','packages':[]},{'step':'reboot'}],[{'step':'updates','packages':[row,row]},{'step':'reboot'}],
            [{'step':'updates','packages':UPDATES[::-1]},{'step':'reboot'}],
            [{'step':'updates','packages':[{**row,'action':'remove'}]},{'step':'reboot'}],
            [{'step':'updates','packages':[{**row,'version':'1 --allow-downgrades'}]},{'step':'reboot'}],
            [{'step':'updates','packages':[{**row,'package':'-o=Dir::Etc=/tmp'}]},{'step':'reboot'}],
            [{'step':'updates','packages':[{**row,'extra':1}]},{'step':'reboot'}],
            [{'step':'updates','packages':[{'action':'install','package':'p%03d'%n,'version':'1'} for n in range(501)]},{'step':'reboot'}]):
        with pytest.raises(ValueError,match='Unsupported release prerequisites'):release.prerequisites(prerequisite_plan(steps))

def test_validate_plan_refuses_unreviewed_prerequisites_before_any_change(monkeypatch):
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(repo_path=lambda name:name))
    release.validate_plan(prerequisite_plan([{'step':'reboot'}]))
    with pytest.raises(ValueError,match='Unsupported release prerequisites'):release.validate_plan(prerequisite_plan([{'step':'shell'}]))
    expired={**ready_plan(),'expires':time.time()-1}
    with pytest.raises(ValueError,match='expired'):release.validate_plan(expired)
    release.validate_plan(expired,expiry=False)

@pytest.mark.parametrize('pending',[False,True])
def test_inspection_reports_a_pending_reboot_as_a_fact_not_a_blocker(monkeypatch,pending):
    inv=inventory()
    def handle(req):
        return inv if req['action']=='inventory' else {'failed_units':'','collector_active':True,'reboot_required':pending}
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(handle=handle,run=lambda cmd,**kw:'',boot_id=lambda:'boot',
        recovery_hook=lambda *a:{'ready':True,'release_upgrade_ready':True}))
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release.shutil,'disk_usage',lambda path:SimpleNamespace(free=10**12))
    result=release.inspection()
    assert result['reboot_required'] is pending
    assert not any('eboot' in blocker for blocker in result['blockers'])

@pytest.mark.parametrize('source,suite,offered', [
    ('20.04','focal','22.04.5 LTS'), ('25.10','questing','26.04 LTS'), ('26.04','resolute','26.10')])
def test_runner_requires_positive_offer_on_new_ubuntu_paths(monkeypatch,source,suite,offered):
    inv=inventory('ubuntu',source,suite)
    raw={'result':'completed','exit':0,'output':f"New release '{offered}' available.\n"}
    stub=SimpleNamespace(handle=lambda req:inv if req['action']=='inventory' else
                         {'failed_units':'','collector_active':True,'reboot_required':False},
                         run=lambda *a,**kw:'',boot_id=lambda:'boot',upgrade_offer=lambda:raw,
                         recovery_hook=lambda *a:{'ready':True,'release_upgrade_ready':True})
    monkeypatch.setattr(release,'bridge',lambda:stub)
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release.shutil,'disk_usage',lambda path:SimpleNamespace(free=10**12))
    baseline=release.inspection()['blockers']
    assert not any('Ubuntu' in reason or 'stable upgrade' in reason for reason in baseline)
    assert release.inspection()['target']['version']==offered[:5]
    raw['output']=f"Release '{offered}' is unavailable."
    assert release.inspection()['blockers']==baseline+['Ubuntu has not offered the expected stable upgrade']


def prerequisite_runner(tmp_path,monkeypatch,steps,*,simulated=None,installs=True,boot=None):
    """A runner fixture whose package database follows the commands it is given."""
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'ROOT',tmp_path)
    monkeypatch.setattr(release,'SERVICE_POLICY_PATH',tmp_path/'policy-rc.d')
    osfile=tmp_path/'os-release';osfile.write_text('ID=ubuntu\nVERSION_ID="24.04"\n');monkeypatch.setattr(release,'OS_RELEASE',osfile)
    base=''.join(f'Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.2-0ubuntu1.18\n\n' for name in ('libssl3','openssl'))
    status=tmp_path/'status';status.write_text(base);monkeypatch.setattr(release,'STATUS_PATH',status)
    extended=tmp_path/'extended_states';extended.write_text('Package: libssl3\nAuto-Installed: 1\n\n');monkeypatch.setattr(release,'EXTENDED_STATES_PATH',extended)
    inv=inventory('ubuntu','22.04','jammy');plan=prerequisite_plan(steps)
    plan.update(target=release.transition(inv),inventory_hash=release.fingerprint({**inv,'status':base}))
    identifier=str(uuid.uuid4());folder=release.directory(identifier)
    (folder/'plan.json').write_text(json.dumps(plan))
    (folder/'state.json').write_text(json.dumps({'state':'accepted','job':identifier,'digest':release.digest(release.canonical(plan))}))
    log={'calls':[],'phases':[],'boot':boot or ['old'],'reboot_required':False}
    def atomic(path,data,*args):
        Path(path).write_bytes(data)
        if Path(path).name=='state.json':log['phases'].append(json.loads(data)['state'])
    def hook(action,value):
        log['calls'].append(action)
        return {'snapshot':'42'} if action=='snapshot' else {'reboot_required':True}
    def run(cmd,**kw):log['calls'].append(cmd);return ''
    def bounded(cmd,**kw):
        log['calls'].append(cmd)
        rows=UPDATES if simulated is None else simulated
        return (''.join(f"Inst {row['package']} [3.0.2-0ubuntu1.18] ({row['version']} Ubuntu:22.04/jammy-updates [amd64])\n" for row in rows),'')
    def handle(req):
        if req['action']=='health':return {'failed_units':'','collector_active':True,'reboot_required':log['reboot_required']}
        return {**inv,'status':status.read_text()}
    def command(cmd,*args):
        log['calls'].append(cmd)
        if cmd[0]=='apt-get' and 'install' in cmd and installs:
            status.write_text(base.replace('3.0.2-0ubuntu1.18','3.0.2-0ubuntu1.20')+(installs if isinstance(installs,str) else ''))
        if cmd[0]=='do-release-upgrade':
            assert (tmp_path/'policy-rc.d').read_bytes()==release.SERVICE_POLICY
    stub=SimpleNamespace(atomic=atomic,run=run,bounded=bounded,handle=handle,recovery_hook=hook,boot_id=lambda:log['boot'][0])
    monkeypatch.setattr(release,'bridge',lambda:stub)
    monkeypatch.setattr(release,'inspection',lambda:{'blockers':[],'reboot_required':log['reboot_required']})
    monkeypatch.setattr(release,'command',command)
    return identifier,log,status

def test_runner_installs_reviewed_updates_reboots_and_continues_once(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[{'step':'updates','packages':UPDATES},{'step':'reboot'}])
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert log['phases'][:3]==['snapshotting','preparing','prepare_reboot_pending'] and state['state']=='prepare_reboot_pending'
    assert log['calls'][0]=='snapshot','the snapshot precedes the first change'
    installs=[c for c in log['calls'] if isinstance(c,list) and c[0]=='apt-get' and '-y' in c]
    assert installs==[['apt-get','-y','-o','Dpkg::Options::=--force-confold','--no-remove','install','--','libssl3=3.0.2-0ubuntu1.20','openssl=3.0.2-0ubuntu1.20']]
    assert ['apt-mark','auto','--','libssl3'] in log['calls'],'an upgraded dependency stays automatically installed'
    assert state['snapshot']=='42' and state['boot_before']=='old'
    assert state['prepared_hash']==release.fingerprint({**inventory('ubuntu','22.04','jammy'),'status':status.read_text()})
    timers=[c for c in log['calls'] if isinstance(c,list) and c[0]=='systemd-run']
    assert len(timers)==1 and timers[0][1]=='--unit=mrpatchy-release-prepare-reboot-'+identifier
    assert not any(isinstance(c,list) and c[0]=='do-release-upgrade' for c in log['calls']),'the transition waits for the reboot'
    assert not (tmp_path/'policy-rc.d').exists()
    with pytest.raises(RuntimeError,match='replay'):release.run_upgrade(identifier)
    # The same boot starts nothing, however often the controller asks.
    assert release.proceed({'job_id':identifier})['state']=='prepare_reboot_pending'
    assert len([c for c in log['calls'] if isinstance(c,list) and c[0]=='systemd-run'])==1
    # A new boot continues exactly once.
    log['boot'][0]='new'
    assert release.proceed({'job_id':identifier})['state']=='prepared'
    assert release.proceed({'job_id':identifier})['state']=='prepared'
    starts=[c for c in log['calls'] if isinstance(c,list) and c[0]=='systemd-run' and c[1]=='--unit=mrpatchy-release-continue-'+identifier]
    assert len(starts)==1 and starts[0][-1]==identifier
    (tmp_path/'os-release').write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert state['state']=='reboot_pending' and state['snapshot']=='42'
    assert log['calls'].count('snapshot')==1,'one snapshot covers both stages'
    assert ['do-release-upgrade','-f','DistUpgradeViewNonInteractive'] in log['calls']
    with pytest.raises(RuntimeError,match='replay'):release.run_upgrade(identifier)

def test_runner_reboots_for_a_pending_reboot_without_touching_packages(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[{'step':'reboot'}])
    log['reboot_required']=True;before=status.read_text()
    release.run_upgrade(identifier)
    assert release.read_state(identifier)['state']=='prepare_reboot_pending'
    assert status.read_text()==before
    assert not any(isinstance(c,list) and c[0] in ('apt-get','apt-mark','do-release-upgrade') for c in log['calls'])
    # The continuation refuses a server that still reports a pending reboot, and uses the one rollback.
    log['boot'][0]='new';release.proceed({'job_id':identifier})
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert state['state']=='rollback_reboot_pending' and 'still pending' in state['error']
    assert log['calls'].count('rollback')==1

def test_runner_refuses_a_reboot_that_became_pending_after_planning(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[])
    log['reboot_required']=True
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert 'became pending after planning' in state['error']
    assert log['calls']==[],'nothing was snapshotted, installed or scheduled'
    assert state['state']=='refused','a refusal before the snapshot step is not a recovery'
    with pytest.raises(RuntimeError,match='replay'):release.run_upgrade(identifier)

def test_runner_blocker_before_the_snapshot_is_a_refusal_not_a_recovery(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[])
    monkeypatch.setattr(release,'inspection',lambda:{'blockers':['Resolve failed services before a release upgrade'],'reboot_required':False})
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert state['state']=='refused' and state['error']=='Resolve failed services before a release upgrade'
    assert 'snapshot' not in state and log['calls']==[]

def test_runner_failure_after_the_snapshot_step_still_needs_recovery(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[])
    def hook(action,value):raise ValueError('snapshot adapter failed')
    monkeypatch.setattr(release.bridge(),'recovery_hook',hook)
    release.run_upgrade(identifier)
    assert release.read_state(identifier)['state']=='recovery_required'

def test_controller_reports_a_runner_refusal_without_recovery(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        job.payload={**job.payload,'_release_submitted':True};s.commit();calls=[]
        def call(h,req,**kw):
            calls.append(req['action'])
            return {'state':'refused','digest':row.digest,'job':job.id,'error':'Resolve failed services before a release upgrade'}
        monkeypatch.setattr(ssh,'call',call)
        with pytest.raises(releases.Refused,match='Resolve failed services'):releases.execute(s,h,job)
        assert calls==['release-status']
        assert job.payload['_release_receipt']['state']=='refused'

@pytest.mark.parametrize(('kwargs','message'),[
    ({'simulated':UPDATES+[{'action':'install','package':'zlib1g','version':'9'}]},'differ from the reviewed list'),
    ({'simulated':UPDATES[:1]},'differ from the reviewed list'),
    ({'installs':False},'do not match the reviewed pending updates'),
    ({'installs':'Package: surprise\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n'},'do not match the reviewed pending updates'),
])
def test_prerequisite_updates_outside_the_approval_use_the_rollback(tmp_path,monkeypatch,kwargs,message):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[{'step':'updates','packages':UPDATES},{'step':'reboot'}],**kwargs)
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert message in state['error'] and state['state']=='rollback_reboot_pending'
    assert log['calls'].count('snapshot')==1 and log['calls'].count('rollback')==1
    if 'simulated' in kwargs:assert not any(isinstance(c,list) and c[0]=='apt-get' and '-y' in c for c in log['calls'])
    assert not any(isinstance(c,list) and c[0]=='systemd-run' and 'prepare-reboot' in c[1] for c in log['calls'])

def test_continuation_requires_the_prepared_inventory(tmp_path,monkeypatch):
    identifier,log,status=prerequisite_runner(tmp_path,monkeypatch,[{'step':'updates','packages':UPDATES},{'step':'reboot'}])
    release.run_upgrade(identifier)
    log['boot'][0]='new';release.proceed({'job_id':identifier})
    status.write_text(status.read_text()+'Package: drift\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n')
    release.run_upgrade(identifier)
    state=release.read_state(identifier)
    assert state['state']=='rollback_reboot_pending' and 'inventory' in state['error']
    assert not any(isinstance(c,list) and c[0]=='do-release-upgrade' for c in log['calls'])

def test_rollback_stops_an_outstanding_prerequisite_reboot_timer(tmp_path,monkeypatch):
    monkeypatch.setattr(release,'ROOT',tmp_path);monkeypatch.setattr(release,'execution_files',lambda:{})
    identifier=str(uuid.uuid4());folder=release.directory(identifier);calls=[]
    (folder/'plan.json').write_text(json.dumps(ready_plan()))
    (folder/'state.json').write_text(json.dumps({'state':'prepare_reboot_pending','job':identifier,'boot_before':'old','snapshot':'42'}))
    unit='mrpatchy-release-prepare-reboot-'+identifier+'.timer'
    def run(cmd,**kw):calls.append(cmd);return unit+' loaded active waiting\n' if cmd[:2]==['systemctl','list-timers'] else ''
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(atomic=lambda p,d:Path(p).write_bytes(d),run=run,boot_id=lambda:'old',
        recovery_hook=lambda *a:{'reboot_required':True}))
    assert release.rollback(identifier)['state']=='rollback_reboot_pending'
    assert ['systemctl','stop',unit] in calls
    names={release.REBOOT_TIMERS[phase] for phase in release.REBOOT_TIMERS}
    assert len(names)==3,'each reboot kind has its own timer'

def test_bridge_dispatches_the_continuation(monkeypatch):
    from target import bridge
    seen=[]
    monkeypatch.setattr(release,'proceed',lambda req:seen.append(req) or {'state':'prepared'})
    assert bridge.handle({'action':'release-continue','job_id':'j'})=={'state':'prepared'} and seen[0]['job_id']=='j'

def test_planner_turns_pending_work_into_steps(monkeypatch):
    ubuntu=release.transition(inventory('ubuntu','22.04','jammy'));debian=release.transition(inventory())
    pending=[]
    monkeypatch.setattr(releases,'pending_updates',lambda identifier,inv:pending)
    assert releases.prerequisite_steps('p',{},ubuntu,False)==[]
    assert releases.prerequisite_steps('p',{},ubuntu,True)==[{'step':'reboot'}]
    pending[:]=UPDATES
    for reboot in (False,True):
        assert releases.prerequisite_steps('p',{},ubuntu,reboot)==[{'step':'updates','packages':UPDATES},{'step':'reboot'}]
    release.prerequisites({'prerequisites':releases.prerequisite_steps('p',{},ubuntu,True)})
    pending[:]=UPDATES+[{'action':'remove','package':'old-kernel','version':''}]
    with pytest.raises(ValueError,match='would remove packages'):releases.prerequisite_steps('p',{},ubuntu,False)
    pending[:]=[{'action':'install','package':'p%03d'%n,'version':'1'} for n in range(501)]
    with pytest.raises(ValueError,match='More than 500'):releases.prerequisite_steps('p',{},ubuntu,False)
    # A Debian release transaction supersedes pending updates; nothing is resolved for them.
    monkeypatch.setattr(releases,'pending_updates',lambda *a:pytest.fail('Debian pending updates are not planned separately'))
    assert releases.prerequisite_steps('p',{},debian,False)==[]
    assert releases.prerequisite_steps('p',{},debian,True)==[{'step':'reboot'}]

@pytest.mark.parametrize('pending',[False,True])
def test_plan_with_a_pending_reboot_is_ready_and_authorizes_the_step(admin,monkeypatch,tmp_path,pending):
    inv=inventory();inv['status']='Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n'
    inspect={'inventory':inv,'fingerprint':release.fingerprint(inv),'target':release.transition(inv),'blockers':[],'reboot_required':pending,
             'custom_validator':False,'execution_files':{},'services':[],'runner_sha256':release.digest(Path(release.__file__).read_bytes())}
    with Session() as s:
        h,row=saved(s,'planning')
        monkeypatch.setattr(releases.apt,'DATA',tmp_path)
        monkeypatch.setattr(releases,'simulate',lambda *a:(tmp_path,tmp_path/'apt.conf',{},[],[{'action':'install','package':'nginx','version':'2'}]))
        monkeypatch.setattr(ssh,'call',lambda host,req,**kw:inspect if req['action']=='release-inspect' else {'configs':{}})
        outcome=releases.build(s,h,row.id)
        plan=releases.body(row)
        assert outcome['state']=='ready' and outcome['blockers']==[]
        assert plan['prerequisites']==([{'step':'reboot'}] if pending else [])
        assert ('Before the upgrade' in plan['authorization']) is pending
        assert row.digest==release.digest(release.canonical(plan)),'the steps are covered by the approved digest'

def test_controller_continues_after_the_prerequisite_reboot_without_replaying(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        receipt=lambda phase,**extra:{'state':phase,'digest':row.digest,'job':job.id,'boot_before':'old',**extra}
        statuses=iter([receipt('prepare_reboot_pending')]*3+[receipt('upgrading'),receipt('complete')])
        replies=iter([OSError('rebooting'),receipt('prepare_reboot_pending'),receipt('prepared',boot_after='new')])
        def call(host,req,**kw):
            calls.append(req['action'])
            if req['action']=='release-continue':
                result=next(replies)
                if isinstance(result,Exception):raise result
                return result
            assert req['action']=='release-status'
            return next(statuses)
        job.payload={**job.payload,'_release_submitted':True};s.commit()
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        assert releases.execute(s,h,job)['outcome']=='complete'
        assert calls.count('release-continue')==3 and 'release-start' not in calls and 'release-rollback' not in calls
        assert calls.index('release-continue')>calls.index('release-status')
        assert job.payload['_release_receipt']['state']=='complete'

def test_controller_rolls_back_when_the_prerequisite_reboot_never_returns(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s);calls=[]
        job.payload={**job.payload,'_release_submitted':True,'_release_health':{'key':'prepare_reboot_pending:old','deadline':time.time()-1}};s.commit()
        def call(host,req,**kw):
            action=req['action'];calls.append(action)
            if action=='release-status':return {'state':'prepare_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'old'}
            if action=='release-continue':return {'state':'prepare_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'old'}
            if action=='recovery-status':return {'boot_id':'restored' if 'release-rollback' in calls else 'old'}
            if action=='release-rollback':
                assert job.payload['_release_receipt']['state']=='rollback_reboot_pending'
                raise OSError('connection closed by reboot')
            assert action=='release-restored';return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call);monkeypatch.setattr(releases.time,'sleep',lambda n:None)
        assert releases.execute(s,h,job)['outcome']=='rolled_back'
        assert calls.count('release-rollback')==1 and 'release-verify' not in calls

def test_release_blockers_are_host_scoped_and_prioritized_by_worker(admin):
    with Session() as s:
        h,_=saved(s)
        s.add_all([Job(id='old',host_id=h.id,action='refresh',created=1),
                   Job(id='next',host_id=h.id,action='inventory',created=2,output='SECRET',payload={'key':'SECRET'}),
                   Job(id='later',host_id=h.id,action='refresh',next_at=time.time()+300),
                   Job(id='running',host_id=h.id,action='refresh',state='running'),
                   Job(id='other',host_id='different',action='refresh')])
        s.commit()
    url='/api/hosts/release-host/release-blockers'
    response=admin.get(url)
    assert response.status_code==200 and 'SECRET' not in response.text
    rows={row['id']:row for row in response.json()['jobs']}
    assert set(rows)=={'old','next','later','running'}
    assert not rows['running']['can_prioritize'] and not rows['later']['can_prioritize']
    assert response.json()['busy'] and not rows['next']['can_prioritize']
    assert admin.post(url+'/running/run-next').status_code==409
    with Session() as s:
        s.get(Job,'running').state='complete'
        s.commit()
    for job,status in [('other',404),('running',409),('later',409),('next',200)]:
        assert admin.post(f'{url}/{job}/run-next').status_code==status
    with Session() as s:
        job=s.get(Job,'next')
        assert job.state=='queued' and job.next_at==worker.RUN_NEXT
        assert job.created==2 and job.payload=={'key':'SECRET'}
    assert any(row['priority'] for row in admin.get(url).json()['jobs'])


def test_release_blocker_cancellation_resolves_saved_plan(admin):
    with Session() as s:
        h,row=saved(s,'planning')
        rid=row.id
        row.job_id='waiting'
        s.add(Job(id='waiting',host_id=h.id,action='release-plan',payload={'plan_id':rid}))
        s.commit()
    with Session() as s:
        s.merge(Setting(key='config',value={'ai_enabled':False,'ai_integration_paused':False}))
        s.commit()
    base='/api/hosts/release-host'
    assert admin.post(base+'/releases').status_code==409
    job=admin.get(base+'/release-blockers').json()['jobs'][0]
    assert job['ai_wait']=='server_ai_off' and not job['can_prioritize']
    assert admin.post(base+'/release-blockers/waiting/run-next').status_code==409
    assert admin.post('/api/operations/jobs/waiting/cancel').status_code==200
    assert not admin.get(base+'/release-blockers').json()['jobs']
    with Session() as s:
        assert s.get(releases.ReleasePlan,rid).state=='cancelled'
        assert s.get(Job,'waiting').state=='cancelled'


def test_rolled_back_release_reports_the_verification_refusal(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        job.payload={**job.payload,'_release_health':{'key':'reboot_pending:old','deadline':time.time()-1}};s.commit()
        def call(h,req,**kw):
            action=req['action']
            if action=='release-status':return {'state':'reboot_pending','digest':row.digest,'boot_before':'old'}
            if action=='release-verify':raise ssh.RemoteFailure('Previously running service did not recover: nginx.service')
            if action=='recovery-status':return {'boot_id':'upgraded'}
            if action=='release-rollback':return {'state':'rolled_back','digest':row.digest,'snapshot':'42','rollback_attempted':True}
            assert action=='release-restored';return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call)
        result=releases.execute(s,h,job)
        assert result=={'outcome':'rolled_back','release_plan':row.id,'reason':'Previously running service did not recover: nginx.service'}
        assert row.state=='rolled_back' and row.error==result['reason'] and job.payload['_release_reason']==result['reason']


def test_rolled_back_release_reports_the_target_error(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        def call(h,req,**kw):
            if req['action']=='release-status':return {'state':'rolled_back','digest':row.digest,'error':'Upgrade command failed; inspect protected runner.log on target'}
            assert req['action']=='release-restored';return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call)
        result=releases.execute(s,h,job)
        assert result['reason']=='Upgrade command failed; inspect protected runner.log on target' and row.error==result['reason']


def test_rolled_back_release_without_a_target_answer_still_states_a_reason(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        job.payload={**job.payload,'_release_health':{'key':'reboot_pending:old','deadline':time.time()-1}};s.commit()
        def call(h,req,**kw):
            action=req['action']
            if action=='release-status':return {'state':'reboot_pending','digest':row.digest,'boot_before':'old'}
            if action=='release-verify':raise OSError('unreachable')
            if action=='recovery-status':return {'boot_id':'old'}
            if action=='release-rollback':return {'state':'rolled_back','digest':row.digest}
            return {'state':'rolled_back'}
        monkeypatch.setattr(ssh,'call',call)
        assert 'did not pass verification' in releases.execute(s,h,job)['reason']


def test_completed_release_reports_no_reason(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        monkeypatch.setattr(ssh,'call',lambda h,req,**kw:{'state':'complete','digest':row.digest})
        assert releases.execute(s,h,job)=={'outcome':'complete','release_plan':row.id} and row.error==''


def test_inactive_services_are_named_after_reboot_and_after_rollback(tmp_path,monkeypatch):
    monkeypatch.setattr(release,'ROOT',tmp_path);monkeypatch.setattr(release,'execution_files',lambda:{})
    inv=inventory();plan=ready_plan();plan['services']=['cron.service','nginx.service']
    identifier=str(uuid.uuid4());folder=release.directory(identifier)
    (folder/'plan.json').write_text(json.dumps(plan))
    (folder/'state.json').write_text(json.dumps({'state':'reboot_pending','boot_before':'old','job':identifier}))
    def run(cmd,**kw):
        # bridge.run raises on the non-zero exit status that is-active uses for an inactive unit.
        if cmd[:2]==['systemctl','is-active'] and cmd[-1]=='nginx.service':raise RuntimeError('inactive\n')
        return 'active\n' if cmd[0]=='systemctl' else ''
    monkeypatch.setattr(release,'bridge',lambda:SimpleNamespace(run=run,boot_id=lambda:'new',
        handle=lambda req:inv if req['action']=='inventory' else {'collector_active':True,'failed_units':''}))
    with pytest.raises(ValueError,match='Restored service is not active: nginx.service'):release.restored(plan)
    monkeypatch.setattr(release,'validate_configs',lambda plan,folder:None)
    monkeypatch.setattr(release,'matches_destination',lambda target,info:True)
    with pytest.raises(ValueError,match='Previously running service did not recover: nginx.service'):release.verify(identifier)


def test_rollback_verification_timeout_names_inactive_service(admin,monkeypatch):
    with Session() as s:
        h,row,job=release_job(s)
        receipt={'state':'rollback_reboot_pending','digest':row.digest,'job':job.id,'boot_before':'old','rollback_attempted':True}
        job.payload={**job.payload,'_release_receipt':receipt,
                     '_release_health':{'key':'rollback_reboot_pending:old','deadline':time.time()-1}}
        s.commit()
        def call(host,req,**kw):
            if req['action']=='recovery-status':return {'boot_id':'restored'}
            assert req['action']=='release-restored'
            raise ssh.RemoteFailure('Previously running service did not recover: nginx.service')
        monkeypatch.setattr(ssh,'call',call)
        with pytest.raises(RuntimeError,match=r'original-system verification failed: .*nginx\.service'):
            releases.execute(s,h,job)
