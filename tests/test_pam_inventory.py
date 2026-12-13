import time

import pytest

from app import pam_inventory, pam_stacks, persistence, startup_inventory as si, startup_ai
from app.db import Session
from target import agent
from tests.test_pam_namespace_agent_view import row,inventory,CONF,INIT
from tests.test_pam_namespace_release import VERIFIED
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned

LOCAL,VENDOR=pam_inventory.ROOTS
SERVICE=LOCAL+'/login'
COMMON=VENDOR+'/common-session'


def capture(monkeypatch,rpm=False):
    def bounded(args,**kwargs):
        if rpm:
            assert args[:3]==['rpm','--noplugins','-qf']
            return unowned(args[-1])['stdout'],'',1
        assert args[:3]==['dpkg-query','-S','--']
        return '', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]),1
    monkeypatch.setattr(agent._bridge(),'bounded',bounded)
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:rpm)
    source={SERVICE:b'auth required pam_unix.so token=PRIVATE\nsession include common-session\n',
        COMMON:b'# comment\nsession required pam_namespace.so \\\n ignore_config_error\n',
        VENDOR+'/login':b'session required pam_namespace.so unmnt_only',
        LOCAL+'/other':b'session optional pam_namespace.so unmnt_only',
        LOCAL+'/sudo':b'auth required pam_unix.so',
        LOCAL+'/cron':b'session required pam_exec.so PRIVATE'}
    report=inventory([row(CONF,'/tmp /tmp-inst/ user root\n'),row(INIT,mode=0o755)])
    report['scope'].extend(pam_inventory.ROOTS)
    report['entries'].extend(row(path) for path in source)
    if not rpm:report['linux_pam_release']=VERIFIED
    agent.pam_stack_capture(report,{p:agent.pam_session_projection(v) for p,v in source.items()},
        {e['path']:'1'*32 for e in report['entries']},time.monotonic()+10)
    assert 'PRIVATE' not in repr(report)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm',[False,True])
def test_service_join_with_fallback_and_shadowing(admin,monkeypatch,rpm):
    report=capture(monkeypatch,rpm)
    store(report)
    result=admin.get('/api/hosts/one/security/startup-inventory').json()
    main=next(item for item in result['items'] if item['path']==CONF)
    assert main['pam_origin']=='custom'
    calls={i['service']:i for i in main['pam_namespace']['services']['calls']}
    assert calls['login']['source']=={'path':COMMON,'line':2}
    assert calls['login']['args']==['ignore_config_error'] and calls['login']['via']==[SERVICE]
    assert calls['login']['reachable_commands']==1
    assert calls['sudo']['fallback'] and calls['sudo']['unmount_only']
    assert calls['sudo']['reachable_commands']==0
    assert 'cron' not in calls
    with Session() as session:plan=startup_ai.file_review(session,'one',report)
    assert any(i['pam_session']['namespace_references'] for i in plan['items'])
    assert 'ignore_config_error' not in repr(plan)


def test_refuse_unrecognized_flags_and_unbound_evidence(monkeypatch):
    assert agent.pam_session_projection(b'session required pam_namespace.so PRIVATE') is None
    assert agent.pam_session_projection(b'@include common-session\n')=='@include common-session\n'
    report=capture(monkeypatch)
    report['pam_stack']['stacks'][SERVICE]=None
    assert 'file_unreadable' in si.pam_namespace_view(report)['services']['gaps']
    report['pam_stack']['stacks'][SERVICE]='session required pam_exec.so /bin/private'
    with pytest.raises(ValueError):persistence.validate(report)


def test_includes_with_no_modules_have_a_shared_budget():
    rows=[{'path':LOCAL+'/s'+str(i),'text':('session include s'+str(i+1)+'\n')*3} for i in range(14)]
    rows.append({'path':LOCAL+'/s14','text':''})
    result=pam_stacks.evaluate(rows,'debian','1.5.3')
    assert any(g['code']=='stack_visit_limit' for s in result['services'] for g in s['gaps'])
