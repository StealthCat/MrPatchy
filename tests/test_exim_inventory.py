import time

import pytest

from app import exim_inventory, persistence, startup_ai, startup_packages
from app.db import Session
from target import agent
from tests.test_exim_scope import inventory,entry,ROOTS
from tests.test_request_key_dpkg import store

LOCAL,GENERATED,RPM=agent.EXIM_MAIN
SETTINGS=agent.EXIM_SETTINGS
INCLUDE='/etc/exim4/extra.conf'
MAIN=b"""# comment
hide password = PRIVATE
TOOL = /usr/bin/tool
system_filter = /etc/filter
system_filter_pipe_transport = address
perl_startup = do PRIVATE
begin routers
delivery:
 driver = accept
 transport = address
query:
 driver = queryprogram
 command = /usr/bin/check PRIVATE
 command_user = mail
begin transports
address:
 driver = pipe
 command = TOOL \\
 # hidden
 PRIVATE
 user = daemon
 use_shell
 begin acl
 acl_check: warn message = ${run{PRIVATE}} ${perl{PRIVATE}}
"""


def capture(monkeypatch,source=None,rpm=False):
    if source is None:source={GENERATED:MAIN,SETTINGS:b"dc_use_split_config='true'\n"}
    report=inventory(ROOTS,[entry(p) for p in source])
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:rpm)
    monkeypatch.setattr(agent,'exim_process',lambda deadline:'observed')
    monkeypatch.setattr(agent,'exim_builtins',lambda deadline,rpm:['_HAVE_X'])
    monkeypatch.setattr(agent,'startup_rpm_package',lambda name,paths,deadline:{RPM:'b'*64})
    agent.exim_capture(report,source,time.monotonic()+10)
    assert 'PRIVATE' not in repr(report)
    persistence.validate(report)
    return report


def assess(report):
    return exim_inventory.view(report,startup_packages.evaluate(report)[0])


def test_command_review(admin,monkeypatch):
    report=capture(monkeypatch)
    store(report)
    page=admin.get('/api/hosts/one/security/startup-inventory?q=/usr/bin/tool').json()
    result=page['items'][0]['exim']
    assert result['split'] and result['config']==GENERATED
    assert 'generated_source' in result['gaps']
    pipe,router,run,perl,startup,system=result['sites']
    assert (pipe['line'],pipe['account'],pipe['shell'],pipe['executable'])==(18,'daemon',True,'/usr/bin/tool')
    assert pipe['routers']==['delivery','system_filter']
    assert router['account']=='mail' and router['executable']=='/usr/bin/check'
    assert [s['kind'] for s in (run,perl,startup,system)]==['run','perl','perl_startup','system_filter']
    assert system['transport']=='address'
    with Session() as session:
        plan=startup_ai.file_review(session,'one',report)
    assert '/usr/bin/tool' not in repr(plan) and 'daemon' not in repr(plan)
    assert any(i['exim']['shell'] for i in plan['items'])


def test_selection_macros_and_unobserved_include(monkeypatch):
    text=b'.ifdef _HAVE_X\n.include /etc/exim4/extra.conf\n.endif\n'
    report=capture(monkeypatch,{LOCAL:text,GENERATED:MAIN,INCLUDE:MAIN})
    view=assess(report)
    assert view['config']==LOCAL and view['sites'][0]['path']==INCLUDE
    report['exim_host']['macros']=None
    assert 'builtin_macros_unobserved' in assess(report)['gaps']
    report=capture(monkeypatch,{LOCAL:text})
    assert 'unobserved_file' in assess(report)['gaps']
    report=capture(monkeypatch,{GENERATED:MAIN,LOCAL:b'\0'})
    assert not assess(report)['sites']


def test_rpm_and_dynamic_fields(monkeypatch):
    report=capture(monkeypatch,{RPM:b'begin transports\nsend:\ndriver=pipe\ncommand=$address PRIVATE\nuser=$local_part\n'},True)
    site=assess(report)['sites'][0]
    assert site['file_provenance']=='modified'
    assert site['account'] is None and site['executable'] is None
    report['exim_host']['rpm']['/etc/other']=None
    with pytest.raises(ValueError):persistence.validate(report)


@pytest.mark.parametrize('change',[{'files':{GENERATED:'secret=PRIVATE'}},{'macros':['A']},
                                  {'runtime':'running'},{'split':'true'},{'files':{LOCAL:'user=root'}}])
def test_reject_unbound_observations(monkeypatch,change):
    report=capture(monkeypatch)
    report['exim_host'].update(change)
    with pytest.raises(ValueError):persistence.validate(report)


def test_builtins_query_uses_no_configured_values(monkeypatch):
    def bounded(args,**kw):
        assert args==['/usr/sbin/exim4','-C','/dev/null','-bP','macros']
        return '_HAVE_X = PRIVATE\n','',0
    monkeypatch.setattr(agent._bridge(),'bounded',bounded)
    with monkeypatch.context() as patch:
        info=agent.SimpleNamespace(st_uid=0,st_mode=0o100755)
        patch.setattr(agent.os,'stat',lambda path,**kwargs:info)
        assert agent.exim_builtins(time.monotonic()+10,False)==['_HAVE_X']
        info.st_mode=0o100777
        assert agent.exim_builtins(time.monotonic()+10,False) is None


def test_native_reference_survives_reduction(monkeypatch):
    from tests.test_exim_commands import NATIVE,INC,INCLUDED,BUILTIN
    report=capture(monkeypatch,{LOCAL:NATIVE.encode(),INC:INCLUDED.encode()})
    report['exim_host']['macros']=sorted(BUILTIN)
    persistence.validate(report)
    sites={item['name']:item for item in assess(report)['sites'] if item['name']}
    assert sites['lookup']['executable']=='/usr/local/bin/qp'
    assert sites['custom_pipe']['executable']=='/opt/inc/deliver'
    assert sites['custom_pipe']['shell'] and sites['custom_pipe']['account']=='nobody'
    assert sites['filter_pipe']['executable']=='/usr/local/sbin/filter-run'
    assert sites['address_pipe']['from_address']
    assert sites['address_pipe']['routers']==['aliases']
    assert 'local_part' not in repr(report)
