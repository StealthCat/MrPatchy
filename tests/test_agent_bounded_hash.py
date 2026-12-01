"""One bounded verification read for vault, evidence, response and repair checks (#190)."""
import hashlib
import os
import re
import stat
import time
from pathlib import Path

import pytest

from target import agent, bridge

AGENT_SOURCE=Path(agent.__file__).read_text()
BRIDGE_SOURCE=Path(bridge.__file__).read_text()
TARGET_SOURCES={path.name:path.read_text() for path in Path(agent.__file__).parent.glob('*.py')}


def open_bytes(tmp_path,data):
    path=tmp_path/'payload';path.write_bytes(data)
    return os.open(path,os.O_RDONLY)


def test_digest_total_and_collected_chunks(tmp_path):
    data=os.urandom(200_000);fd=open_bytes(tmp_path,data);chunks=[]
    try:sha256,total=agent.bounded_fd_sha256(fd,len(data),ValueError,'over',chunks)
    finally:os.close(fd)
    assert (sha256,total)==(hashlib.sha256(data).hexdigest(),len(data))
    assert b''.join(chunks)==data


def test_limit_is_inclusive_and_one_extra_byte_fails_with_the_callers_error(tmp_path):
    fd=open_bytes(tmp_path,b'x'*10)
    try:assert agent.bounded_fd_sha256(fd,10,ValueError,'over')[1]==10
    finally:os.close(fd)
    fd=open_bytes(tmp_path,b'x'*11)
    try:
        with pytest.raises(TimeoutError,match='^Staging hash budget exceeded$'):
            agent.bounded_fd_sha256(fd,10,TimeoutError,'Staging hash budget exceeded')
    finally:os.close(fd)


def test_time_budget_fails_closed(tmp_path,monkeypatch):
    clock=iter([0.0,agent.EVIDENCE_HASH_SECONDS+1])
    monkeypatch.setattr(agent.time,'monotonic',lambda:next(clock))
    fd=open_bytes(tmp_path,b'abc')
    try:
        with pytest.raises(ValueError,match='^Response verification budget exceeded$'):
            agent.bounded_fd_sha256(fd,1024,ValueError,'Response verification budget exceeded')
    finally:os.close(fd)


def test_published_payload_check_stops_at_the_approved_size(tmp_path,monkeypatch):
    """A payload that keeps growing during verification fails at the approved
    size instead of being read until the 30-second deadline."""
    (tmp_path/'published').write_bytes(b'approved')
    parent=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        info=os.stat('published',dir_fd=parent)
        identity=agent.repair_payload_identity(info)
        plan={'payload':{'identity':identity,'sha256':hashlib.sha256(b'approved').hexdigest()},
              'stage_plan':{'replacement_mode':stat.S_IMODE(info.st_mode)}}
        real_read=os.read
        monkeypatch.setattr(os,'read',lambda fd,size:real_read(fd,size) or b'g'*size)
        started=time.monotonic()
        with pytest.raises(TimeoutError,match='^Published hash budget exceeded$'):
            agent.repair_published_file(parent,'published',plan)
        assert time.monotonic()-started<5
    finally:os.close(parent)


def test_published_payload_check_still_accepts_the_approved_bytes(tmp_path):
    (tmp_path/'published').write_bytes(b'approved')
    parent=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        info=os.stat('published',dir_fd=parent);identity=agent.repair_payload_identity(info)
        plan={'payload':{'identity':identity,'sha256':hashlib.sha256(b'approved').hexdigest()},
              'stage_plan':{'replacement_mode':stat.S_IMODE(info.st_mode)}}
        result=agent.repair_published_file(parent,'published',plan)
    finally:os.close(parent)
    assert result=={'sha256':plan['payload']['sha256'],'size':8,'identity':identity}


def test_verification_reads_are_not_hand_copied_again():
    # The bridge's helper is the target's only bounded hash loop; the agent delegates to it, and the
    # evidence copy goes through it with a sink.
    for name,source in TARGET_SOURCES.items():
        expected=1 if name=='bridge.py' else 0
        assert len(re.findall(r'hashlib\.sha256\(\)',source))==expected,name
        assert len(re.findall(r'os\.read\((?:fd|file_fd|source),(?:65536|1024\*1024)\)',source))==expected,name
        assert len(re.findall(r'\.read\(1024\*1024\)',source))==0,name
    assert '_bridge().bounded_fd_sha256(' in AGENT_SOURCE
    for message in ('Vault verification budget exceeded','Evidence export exceeded its budget',
                    'Response verification budget exceeded','Published hash budget exceeded',
                    'Hash budget exhausted','Vendor hashing limit exceeded','Evidence read budget exceeded',
                    'Evidence copy budget exceeded'):
        assert AGENT_SOURCE.count(message)==1
    assert AGENT_SOURCE.count('Staging hash budget exceeded')==2
    assert len(re.findall(r'=bounded_fd_sha256\(fd,',AGENT_SOURCE))==10
    assert len(re.findall(r'=bounded_fd_sha256\(stream\.fileno\(\),',AGENT_SOURCE))==1
    assert len(re.findall(r'=bounded_fd_sha256\(file_fd,',BRIDGE_SOURCE))==1
    assert len(re.findall(r'=bounded_fd_sha256\(source,[^\n]*\n[^\n]*sink=stream\.write\)',AGENT_SOURCE))==1


def test_caller_deadline_replaces_the_default_budget(tmp_path,monkeypatch):
    # An absolute caller deadline is honoured even when the default 30-second budget would still allow the read.
    monkeypatch.setattr(agent.time,'monotonic',lambda:100.0)
    fd=open_bytes(tmp_path,b'abc')
    try:
        with pytest.raises(TimeoutError,match='^Evidence read budget exceeded$'):
            agent.bounded_fd_sha256(fd,1024,TimeoutError,'Evidence read budget exceeded',deadline=99.0)
    finally:os.close(fd)
    fd=open_bytes(tmp_path,b'abc')
    try:assert agent.bounded_fd_sha256(fd,1024,TimeoutError,'x',deadline=100.0)==(hashlib.sha256(b'abc').hexdigest(),3)
    finally:os.close(fd)


def test_sink_receives_every_byte_within_the_limit_and_nothing_past_it(tmp_path):
    data=os.urandom(150_000);fd=open_bytes(tmp_path,data);received=bytearray()
    try:assert agent.bounded_fd_sha256(fd,len(data),ValueError,'over',sink=received.extend)[1]==len(data)
    finally:os.close(fd)
    assert bytes(received)==data
    fd=open_bytes(tmp_path,data);received=bytearray()
    try:
        with pytest.raises(ValueError,match='^over$'):
            agent.bounded_fd_sha256(fd,100_000,ValueError,'over',sink=received.extend)
    finally:os.close(fd)
    # Only whole chunks that passed the limit check reached the sink.
    assert len(received)<=100_000 and bytes(received)==data[:len(received)]


def vendor_manifest(paths):
    return {'package':'demo','architecture':'amd64','version':'1.0-1',
            'entries':[{'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
                        'size':path.stat().st_size} for path in paths]}


def test_vendor_inspect_matches_and_reports_changed_content_through_the_shared_read(tmp_path,monkeypatch):
    monkeypatch.setattr(agent,'vendor_identity',lambda manifest:None)
    same=tmp_path/'same';same.write_bytes(b'vendor default\n')
    changed=tmp_path/'changed';changed.write_bytes(b'original\n')
    manifest=vendor_manifest([same,changed]);changed.write_bytes(b'modified!\n')
    result=agent.vendor_inspect(manifest)
    assert result['examined']==2 and result['gaps']==[]
    assert result['findings']==[{'path':str(changed),'status':'content_differs','expected_sha256':manifest['entries'][1]['sha256'],
                                 'observed_sha256':hashlib.sha256(b'modified!\n').hexdigest()}]


def test_vendor_inspect_charges_a_partly_read_file_to_the_cumulative_budget(tmp_path,monkeypatch):
    """A file that fails part-way still spends the shared 128 MiB budget, as the hand-written loop did.

    The first read stands in for a large file by leaving its offset 6 bytes short of the cumulative
    ceiling, so only 6 bytes of budget remain for the 10-byte second file."""
    monkeypatch.setattr(agent,'vendor_identity',lambda manifest:None)
    paths=[]
    for index in range(2):
        path=tmp_path/f'file{index}';path.write_bytes(b'v'*10);paths.append(path)
    limits=[];real=agent.bounded_fd_sha256
    def first_fails_after_reading(fd,limit,error,message,**options):
        limits.append(limit)
        if len(limits)==1:
            os.lseek(fd,128*1024*1024-6,os.SEEK_SET);raise error(message)
        return real(fd,limit,error,message,**options)
    monkeypatch.setattr(agent,'bounded_fd_sha256',first_fails_after_reading)
    result=agent.vendor_inspect(vendor_manifest(paths))
    assert limits==[32*1024*1024,6]
    assert result['gaps']==[str(path)+': TimeoutError' for path in paths] and result['skipped']==2
    assert result['examined']==0 and result['findings']==[]


def test_budget_error_is_separate_from_the_growth_error(tmp_path,monkeypatch):
    fd=open_bytes(tmp_path,b'x'*11)
    try:
        with pytest.raises(ValueError,match='^grew$'):
            bridge.bounded_fd_sha256(fd,10,ValueError,'grew',deadline=float('inf'),budget=(TimeoutError,'late'))
    finally:os.close(fd)
    fd=open_bytes(tmp_path,b'abc')
    try:
        with pytest.raises(TimeoutError,match='^late$'):
            bridge.bounded_fd_sha256(fd,10,ValueError,'grew',deadline=time.monotonic()-1,budget=(TimeoutError,'late'))
    finally:os.close(fd)


def test_agent_helper_delegates_to_the_bridge_with_its_own_default_budget(tmp_path,monkeypatch):
    calls=[]
    real=bridge.bounded_fd_sha256
    def record(*args,**kwargs):
        calls.append(kwargs);return real(*args,**kwargs)
    monkeypatch.setattr(bridge,'bounded_fd_sha256',record)
    monkeypatch.setattr(agent,'_bridge',lambda:bridge)
    fd=open_bytes(tmp_path,b'abc')
    try:
        before=time.monotonic()
        assert agent.bounded_fd_sha256(fd,10,ValueError,'over')==(hashlib.sha256(b'abc').hexdigest(),3)
    finally:os.close(fd)
    assert len(calls)==1
    assert before+agent.EVIDENCE_HASH_SECONDS<=calls[0]['deadline']<=time.monotonic()+agent.EVIDENCE_HASH_SECONDS


def test_hash_artifact_uses_the_shared_read_and_keeps_its_messages(tmp_path,monkeypatch):
    path=tmp_path/'artifact';path.write_bytes(b'a'*200_000)
    seen=[]
    real=bridge.bounded_fd_sha256
    def record(fd,limit,error,message,**kwargs):
        seen.append((limit,message,kwargs.get('budget')));return real(fd,limit,error,message,**kwargs)
    monkeypatch.setattr(bridge,'bounded_fd_sha256',record)
    monkeypatch.setattr(agent,'_bridge',lambda:bridge)
    assert agent.hash_artifact(path,{})==hashlib.sha256(b'a'*200_000).hexdigest()
    assert seen==[(128*1024*1024,'File grew beyond the hash limit',(ValueError,'Hash time budget exceeded'))]
    real_read=os.read
    monkeypatch.setattr(os,'read',lambda fd,size:real_read(fd,size) or b'g'*size)
    monkeypatch.setattr(bridge,'bounded_fd_sha256',lambda fd,limit,*args,**kwargs:real(fd,1024,*args,**kwargs))
    path.write_bytes(b'b')
    with pytest.raises(ValueError,match='^File grew beyond the hash limit$'):agent.hash_artifact(path,{})


def test_agent_file_status_hashes_through_the_shared_read_and_rejects_growth(tmp_path,monkeypatch):
    path=tmp_path/'managed';path.write_bytes(b'managed bytes')
    monkeypatch.setattr(bridge.os,'fstat',lambda fd,real=os.fstat:_root_owned(real(fd)))
    result=bridge.agent_file_status(str(path))
    assert result['sha256']==hashlib.sha256(b'managed bytes').hexdigest()
    real_read=os.read
    monkeypatch.setattr(bridge.os,'read',lambda fd,size:real_read(fd,size) or b'g'*size)
    assert bridge.agent_file_status(str(path))=={'unsafe':True}


def test_agent_file_status_keeps_a_distinct_budget_message(tmp_path,monkeypatch):
    path=tmp_path/'managed';path.write_bytes(b'managed bytes')
    monkeypatch.setattr(bridge.os,'fstat',lambda fd,real=os.fstat:_root_owned(real(fd)))
    seen=[];real=bridge.bounded_fd_sha256
    def record(fd,limit,error,message,**kwargs):
        seen.append((limit,message,kwargs.get('budget')));return real(fd,limit,error,message,**kwargs)
    monkeypatch.setattr(bridge,'bounded_fd_sha256',record)
    assert 'sha256' in bridge.agent_file_status(str(path))
    assert seen==[(1_000_000,'Managed file grew',(ValueError,'Managed file read budget exceeded'))]


def _root_owned(info):
    values={name:getattr(info,name) for name in dir(info) if name.startswith('st_')}
    values['st_uid']=0;values['st_mode']=info.st_mode&~0o022
    from types import SimpleNamespace
    return SimpleNamespace(**values)
