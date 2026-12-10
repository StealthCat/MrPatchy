"""Read-only Docker/Podman collector bridge action (#2065, part of #1943)."""
import json
import subprocess
from pathlib import Path

import pytest

from app import workload_inventory as wi
from target import bridge

ID_A='a'*64
ID_B='b'*64
ID_C='c'*64
DIGEST_1='1'*64
DIGEST_2='2'*64


def line(cid,name,status,pid,image,reference):
    return json.dumps([cid,name,status,pid,image,reference])


class Runtime:
    """Fake fixed runtime binaries: records every argument list and environment."""

    def __init__(self,monkeypatch,installed=('docker','podman'),responses=None):
        self.calls=[];self.responses=responses or {}
        paths={path for name in installed for path in bridge.WORKLOAD_BINARIES[name][:1]}
        real_is_file=Path.is_file
        monkeypatch.setattr(Path,'is_file',lambda self:str(self) in paths if str(self) in
            {p for values in bridge.WORKLOAD_BINARIES.values() for p in values} else real_is_file(self))
        monkeypatch.setattr(bridge,'bounded',self.run)

    def run(self,args,**kwargs):
        self.calls.append((args,kwargs))
        runtime=Path(args[0]).name;verb=args[1]
        result=self.responses.get((runtime,verb),('','',0))
        if isinstance(result,BaseException):raise result
        return result


def test_both_runtimes_report_running_stopped_and_tags(monkeypatch):
    docker_inspect='\n'.join([line(ID_A,'/web','running',4242,'sha256:'+DIGEST_1,'nginx:1.25'),
                              line(ID_B,'/old','exited',0,'sha256:'+DIGEST_1,'nginx:latest')])
    podman_inspect=line(ID_C,'db','paused',77,DIGEST_2,'docker.io/library/postgres:16')
    fake=Runtime(monkeypatch,responses={
        ('docker','ps'):(ID_A+'\n'+ID_B+'\n','',0),('docker','container'):(docker_inspect,'',0),
        ('podman','ps'):(ID_C+'\n','',0),('podman','container'):(podman_inspect,'',0)})
    report=bridge.handle({'action':'container-workloads'})
    assert report['runtimes']=={'docker':{'accessible':True},'podman':{'accessible':True}}
    assert report['not_installed']==[] and report['truncated'] is False
    by_id={item['id']:item for item in report['containers']}
    assert by_id[ID_A]=={'runtime':'docker','id':ID_A,'name':'web','state':'running','image_digest':'sha256:'+DIGEST_1,'image_tag':'nginx:1.25','pids':[4242]}
    assert by_id[ID_B]['state']=='stopped' and by_id[ID_B]['pids']==[]
    # Podman reports bare image ids and unprefixed names; paused containers still have processes.
    assert by_id[ID_C]['image_digest']=='sha256:'+DIGEST_2 and by_id[ID_C]['name']=='db' and by_id[ID_C]['state']=='running'
    normalized=wi.normalize(report)
    assert normalized['rejected']==0 and len(normalized['workloads'])==3
    assert next(i for i in normalized['images'] if i['digest']=='sha256:'+DIGEST_1)['tags']==['nginx:1.25','nginx:latest']


def test_only_fixed_read_only_commands_with_pinned_environment(monkeypatch):
    fake=Runtime(monkeypatch,installed=('docker',),responses={
        ('docker','ps'):(ID_A+'\n','',0),('docker','container'):(line(ID_A,'/web','running',1,'sha256:'+DIGEST_1,'web:1'),'',0)})
    bridge.container_workloads()
    assert [args[1:] for args,_ in fake.calls]==[['ps','-aq','--no-trunc'],['container','inspect','--format',bridge.WORKLOAD_TEMPLATE,ID_A]]
    for args,kwargs in fake.calls:
        assert args[0]=='/usr/bin/docker'
        assert kwargs['env']=={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DOCKER_HOST':'unix:///var/run/docker.sock'}
        assert kwargs['stdin'] is subprocess.DEVNULL and kwargs['timeout']==10 and kwargs['limit']==1_000_000
    # The template selects six named fields only: no environment, mounts, labels or credentials.
    for field in ('Env','Mounts','Labels','Args','Cmd','HostConfig','Volumes'):
        assert field not in bridge.WORKLOAD_TEMPLATE


def test_extra_fields_from_runtime_cannot_be_returned(monkeypatch):
    leaked=json.dumps([ID_A,'/web','running',1,'sha256:'+DIGEST_1,'web:1',{'Env':['TOKEN=secret']}])
    Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):(ID_A,'',0),('docker','container'):(leaked,'',0)})
    report=bridge.container_workloads()
    assert report['containers']==[] and report['runtimes']['docker']=={'accessible':True,'incomplete':'malformed_output'}
    assert 'secret' not in json.dumps(report)


def test_action_accepts_no_arguments():
    with pytest.raises(ValueError,match='accepts no arguments'):
        bridge.handle({'action':'container-workloads','runtime':'docker'})


def test_missing_runtimes_are_gaps_not_empty_inventory(monkeypatch):
    fake=Runtime(monkeypatch,installed=())
    report=bridge.container_workloads()
    assert fake.calls==[] and report['runtimes']=={} and report['not_installed']==['docker','podman']
    gaps=wi.normalize(report)['gaps']
    assert 'docker runtime did not report; its workloads are unknown.' in gaps
    assert 'podman runtime did not report; its workloads are unknown.' in gaps


@pytest.mark.parametrize('stderr,reason',[
    ('Got permission denied while trying to connect to the Docker daemon socket','permission_denied'),
    ('Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?','daemon_unavailable'),
    ('something unexpected','failed'),
])
def test_runtime_failures_are_explicit(monkeypatch,stderr,reason):
    Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):('',stderr,1)})
    report=bridge.container_workloads()
    assert report['runtimes']['docker']=={'accessible':False,'reason':reason} and report['containers']==[]
    assert 'docker runtime was present but not accessible; its workloads are unknown.' in wi.normalize(report)['gaps']
    assert stderr not in json.dumps(report)


@pytest.mark.parametrize('error,reason',[
    (TimeoutError('Operation timed out'),'timeout'),
    (RuntimeError('Operation output exceeded 16 MB limit'),'output_limit'),
    (OSError('exec format error'),'failed'),
])
def test_timeout_and_oversized_output_are_explicit(monkeypatch,error,reason):
    Runtime(monkeypatch,installed=('podman',),responses={('podman','ps'):error})
    assert bridge.container_workloads()['runtimes']['podman']=={'accessible':False,'reason':reason}


def test_malformed_listing_is_rejected_whole(monkeypatch):
    Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):(ID_A+'\n../etc/passwd\n','',0)})
    report=bridge.container_workloads()
    assert report['runtimes']['docker']=={'accessible':False,'reason':'malformed_output'} and report['containers']==[]


def test_container_removed_between_list_and_inspect_is_a_coverage_note(monkeypatch):
    Runtime(monkeypatch,installed=('docker',),responses={
        ('docker','ps'):(ID_A+'\n'+ID_B+'\n','',0),
        ('docker','container'):(line(ID_A,'/web','running',3,'sha256:'+DIGEST_1,'web:1'),'Error: No such container: '+ID_B,1)})
    report=bridge.container_workloads()
    assert report['runtimes']['docker']=={'accessible':True,'incomplete':'changed_during_collection'}
    assert [item['id'] for item in report['containers']]==[ID_A]
    Runtime(monkeypatch,installed=('docker',),responses={
        ('docker','ps'):(ID_B+'\n','',0),('docker','container'):('','Error: No such object: '+ID_B,1)})
    assert bridge.container_workloads()['runtimes']['docker']=={'accessible':True,'incomplete':'changed_during_collection'}


def test_more_than_bound_containers_sets_truncated(monkeypatch):
    ids=[format(n,'064x') for n in range(bridge.WORKLOAD_MAX_CONTAINERS+5)]
    fake=Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):('\n'.join(ids),'',0),('docker','container'):('','',0)})
    report=bridge.container_workloads()
    assert report['truncated'] is True
    assert len(fake.calls[1][0])==5+bridge.WORKLOAD_MAX_CONTAINERS


def test_oversized_fields_and_digest_references_are_not_tags(monkeypatch):
    rows=[line(ID_A,'/'+'n'*300,'running',1,'sha256:'+DIGEST_1,'web:1'),
          line(ID_B,'/web','running',True,'sha256:'+DIGEST_1,'sha256:'+DIGEST_1),
          line(ID_C,'/api','created',0,'sha256:'+DIGEST_2,DIGEST_2[:12])]
    Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):('\n'.join([ID_A,ID_B,ID_C]),'',0),('docker','container'):('\n'.join(rows),'',0)})
    report=bridge.container_workloads()
    by_id={item['id']:item for item in report['containers']}
    assert ID_A not in by_id and report['runtimes']['docker']['incomplete']=='malformed_output'
    assert by_id[ID_B]['image_tag'] is None and by_id[ID_B]['pids']==[]
    assert by_id[ID_C]['image_tag'] is None and by_id[ID_C]['state']=='stopped'


def test_replaced_container_and_tag_movement_are_detected(monkeypatch):
    def collect(cid,digest):
        Runtime(monkeypatch,installed=('docker',),responses={('docker','ps'):(cid,'',0),
            ('docker','container'):(line(cid,'/web','running',9,'sha256:'+digest,'web:stable'),'',0)})
        return wi.normalize(bridge.container_workloads())
    change=wi.compare(collect(ID_A,DIGEST_1),collect(ID_B,DIGEST_2))
    assert change['replaced']==[['docker:'+ID_A,'docker:'+ID_B]]
    assert change['retagged']=={'web:stable':['sha256:'+DIGEST_2]}


@pytest.mark.parametrize('runtime', ['docker', 'podman'])
def test_repository_digest_reference_is_not_a_tag(monkeypatch, runtime):
    pinned = 'registry.example:5000/team/web:stable@sha256:' + DIGEST_1
    tagged = 'registry.example:5000/team/api:stable'
    inspect = '\n'.join([line(ID_A, '/web', 'running', 1, 'sha256:' + DIGEST_1, pinned),
                         line(ID_B, '/api', 'running', 2, 'sha256:' + DIGEST_2, tagged)])
    Runtime(monkeypatch, installed=(runtime,), responses={
        (runtime, 'ps'): ('\n'.join([ID_A, ID_B]), '', 0),
        (runtime, 'container'): (inspect, '', 0),
    })
    rows = bridge.container_workloads()['containers']
    assert [(row['image_digest'], row['image_tag']) for row in rows] == [
        ('sha256:' + DIGEST_1, None), ('sha256:' + DIGEST_2, tagged),
    ]
