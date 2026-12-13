import time

import pytest

from app import persistence,startup_ai,tuned_inventory as tuned,tuned_profiles
from app.db import Session
from target import agent
from tests.test_mercurial_scope import inventory,entry
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned

ACTIVE=tuned.STATE[0]
LOCAL='/etc/tuned/site/tuned.conf'
VENDOR='/usr/lib/tuned/site/tuned.conf'


def capture(monkeypatch,rpm=True,extra=None):
    def bounded(args,**kwargs):
        if rpm:
            assert args[:3]==['rpm','--noplugins','-qf']
            return unowned(args[-1])['stdout'],'',1
        assert args[:3]==['dpkg-query','-S','--']
        return '', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]),1
    monkeypatch.setattr(agent._bridge(),'bounded',bounded)
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:rpm)
    source={ACTIVE:b'site\n',LOCAL:b'[main]\ninclude=site,-optional\n[script]\nscript=local.sh\n'
            b'[cpu]\npassword=PRIVATE\nscript_pre=/bin/check\npriority=5\nuname_regex=Linux\n',
            VENDOR:b'[script]\nscript=vendor.sh\n'}
    source.update(extra or {})
    report=inventory(tuned.ROOTS,[entry(p) for p in source])
    with monkeypatch.context() as patch:
        patch.setattr(agent.os.path,'isfile',lambda path:path=='/usr/sbin/tuned')
        agent.tuned_capture(report,source,time.monotonic()+10)
    assert 'PRIVATE' not in repr(report)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm',[True,False])
def test_review(admin,monkeypatch,rpm):
    report=capture(monkeypatch,rpm)
    store(report)
    page=admin.get('/api/hosts/one/security/startup-inventory?q=local.sh').json()
    view=page['items'][0]['tuned']
    assert view['status']=='resolved' and not view['gaps'] and not view['authorizes_response']
    assert set(view['files'].values())=={'custom'}
    assert [i['path'] for i in view['items']]==['/usr/lib/tuned/site/vendor.sh','/etc/tuned/site/local.sh','/bin/check']
    assert view['items'][2]['conditions'] and view['items'][2]['arguments']['apply']==['apply','DEVICE']
    with Session() as session:
        plan=startup_ai.file_review(session,'one',report)
    assert 'local.sh' not in repr(plan) and 'PRIVATE' not in repr(plan)
    assert any(i['tuned']['profile_scripts']==3 for i in plan['items'])


@pytest.mark.parametrize('source',[b'[main]\ninclude=${f:exec:PRIVATE}',b'[script]\nscript=${variable}',
                                   b'[main]\ninclude=bad\\name',b'\x00',b'X'*65537])
def test_unsafe_projection(source):
    assert agent.tuned_reduce(LOCAL,source) is None


def test_metadata_and_unobserved_inputs(monkeypatch):
    report=capture(monkeypatch)
    data=report['tuned']
    data['files'][LOCAL]='[script]\npassword=PRIVATE'
    with pytest.raises(ValueError):persistence.validate(report)
    data['files'][LOCAL]=None
    assert tuned.view(report)['gaps']==['file_unreadable']
    data['files'][ACTIVE]=None
    assert tuned.view(report)['gaps']==['state_file_unobserved']
    data['files'][ACTIVE]=''
    assert tuned.view(report)['gaps']==['recommended_profile_not_modeled']
    report['state']='incomplete'
    assert not tuned.view(report)['items']
    data['files']['/etc/other']=None
    with pytest.raises(ValueError):persistence.validate(report)


def test_repeated_script_merge_is_bounded():
    names=['p'+str(i) for i in range(15)]
    files={root+'/'+name+'/tuned.conf':{'type':'absent'} for root in tuned.ROOTS for name in names}
    for name in names:
        files['/etc/tuned/'+name+'/tuned.conf']={'type':'file','text':'[script]\n'+('script=start' if name=='p0' else 'priority=0')}
    result=tuned_profiles.evaluate({'family':'rpm','installed':True,'files':files,
        'listings':{r:names for r in tuned.ROOTS},'active_profile':{'state':'present','text':' '.join(names)},
        'profile_mode':{'state':'absent'},'post_loaded_profile':{'state':'absent'}})
    assert result['status']=='incomplete' and result['gaps'][0]['kind']=='input_over_limit'


def test_scope_additive_and_custom_paths_still_walked_once(monkeypatch):
    from pathlib import PurePosixPath
    monkeypatch.setattr(agent,'Path',PurePosixPath)
    scope=agent.validate_custom_paths([])
    assert set(tuned.ROOTS)<=set(scope) and len(scope)+16<=persistence.MAX_SCOPE
    assert set(tuned.ROOTS)<=set(persistence.ADDITIVE_BUILTIN_SCOPE)
    for path in ('/usr/lib/tuned','/etc/tuned/site'):
        selected=agent.validate_custom_paths([path])
        assert selected.count(path)==1
        if path.endswith('site'):
            assert '/etc/tuned' not in selected


@pytest.mark.parametrize('command,rules,expected',[
    ('0',b'[site]','balanced'),('1',b'[site]','site'),('1',b'[site]\nvirt=PRIVATE',None)])
def test_automatic_selection(monkeypatch,command,rules,expected):
    report=capture(monkeypatch,extra={tuned.MAIN:('recommend_command='+command+'\ndefault_instance_priority=7').encode(),
        tuned.STATE[1]:b'auto','/usr/lib/tuned/recommend.d/50-tuned.conf':b'[ignored]',
        '/etc/tuned/recommend.d/50-tuned.conf':rules,
        '/etc/tuned/balanced/tuned.conf':b'[script]\nscript=balanced.sh'})
    result=tuned.view(report)
    assert result['mode']=='auto'
    if expected:
        assert result['status']=='resolved'
        assert result['recommendation']['possible']==[expected]
        assert any(i['priority']==7 for i in result['items'])
    else:
        assert result['status']=='incomplete' and not result['items']
        assert result['recommendation']['possible']==['site','balanced']
        assert result['recommendation']['programs']==[['virt-what']]
