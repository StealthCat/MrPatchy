import time

import pytest

from app import haproxy_inventory as ha, persistence, startup_ai, startup_inventory
from app.db import Session
from target import agent
from tests.test_haproxy_conf_d import _entry,_inventory,CONF,DIR
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned


def manager(command='-Ws -f $CONFIG $EXTRAOPTS',env='CONFIG=/etc/haproxy/haproxy.cfg',files=ha.ENV):
    return ('LoadState=loaded\nDropInPaths=/etc/systemd/system/haproxy.service.d/override.conf\n'
            'ExecStart={ path=/usr/sbin/haproxy ; argv[]=/usr/sbin/haproxy '+command+' ; ignore_errors=no ; pid=5 }\n'
            'Environment='+env+'\nUser=service\nGroup=\nWorkingDirectory=\nRootDirectory=/\n'
            'PassEnvironment=\nUnsetEnvironment=\n'+''.join('EnvironmentFiles='+p+' (ignore_errors=yes)\n' for p in files))


def receipt(monkeypatch,properties,settings=b'EXTRAOPTS="-q"\n',rpm=False):
    def bounded(args,**kwargs):
        if args[0]=='/usr/bin/systemctl':
            assert args[-1]=='haproxy.service' and args[1]=='show'
            return properties,'',0
        if rpm:
            assert args[:3]==['rpm','--noplugins','-qf']
            return unowned(args[-1])['stdout'],'',1
        assert args[:3]==['dpkg-query','-S','--']
        return '', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]),1
    monkeypatch.setattr(agent._bridge(),'bounded',bounded)
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:rpm)
    report=_inventory([_entry(CONF,'program service\n command /bin/demo\n'),
                       _entry(DIR+'/side.cfg','program other\n command /bin/other\n'),_entry(ha.ENV[0])])
    report['scope'].extend(ha.ENV)
    report['missing_roots']=[ha.ENV[1]]
    agent.haproxy_capture(report,{ha.ENV[0]:agent.haproxy_environment(settings)},
                           {e['path']:'1'*32 for e in report['entries']},time.monotonic()+10)
    assert 'PRIVATE' not in repr(report)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm',[False,True])
def test_merged_unit_selection_and_advisory(monkeypatch,admin,rpm):
    command='-Ws -f $CONFIG'+(' -f /etc/haproxy/conf.d' if rpm else '')+' $EXTRAOPTS'
    report=receipt(monkeypatch,manager(command),rpm=rpm)
    store(report)
    page=admin.get('/api/hosts/one/security/startup-inventory').json()
    main=next(row for row in page['items'] if row['path']==CONF)
    assert main['haproxy_origin']=='custom'
    result=main['haproxy']
    assert result['selection']['observed'] and result['selection']['complete']
    assert result['selection']['argv'][-1]=='-q'
    assert result['selection']['dropins'][0].endswith('override.conf')
    assert result['program_count']==1+int(rpm)
    assert result['programs'][0]['runs_as']['user_note']=='Service account service'
    with Session() as session:plan=startup_ai.file_review(session,'one',report)
    item=next(i for i in plan['items'] if i['path']==CONF)
    assert item['haproxy']['programs']==1+int(rpm)
    assert '/bin/demo' not in repr(plan) and 'override.conf' not in repr(plan)


def test_override_and_check_mode_block_assumptions(monkeypatch):
    report=receipt(monkeypatch,manager('-c -f /etc/other.cfg'))
    result=startup_inventory.haproxy_view(report['entries'][0],report)
    assert result['selection']['check_only'] and not result['complete']
    assert {'config_files_changed','config_check_only'}<={g['code'] for g in result['gaps']}


@pytest.mark.parametrize('value',['TOKEN=PRIVATE','CONFIG=$(PRIVATE)','CONFIG=PRIVATE','LD_PRELOAD=/PRIVATE'])
def test_unmodelled_settings_never_reach_receipt(monkeypatch,value):
    report=receipt(monkeypatch,manager(env=value),value.encode())
    selection=ha.selection(report)
    assert not selection['observed'] and not selection['complete']
    assert {g['code'] for g in selection['gaps']}=={'unit_unobserved','environment_file_unobserved'}


@pytest.mark.parametrize('change',[{'argv':['/bin/other']},{'files':['/etc/other']},{'environment':{'TOKEN':'value'}},
                                    {'dropins':['other']},{'user':42}])
def test_reject_mutated_service_data(monkeypatch,change):
    report=receipt(monkeypatch,manager())
    report['haproxy_host']['unit'].update(change)
    with pytest.raises(ValueError):persistence.validate(report)
