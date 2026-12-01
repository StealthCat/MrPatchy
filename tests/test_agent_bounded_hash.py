"""One bounded verification read for vault, evidence, response and repair checks (#190)."""
import hashlib
import os
import re
import stat
import time
from pathlib import Path

import pytest

from target import agent

AGENT_SOURCE=Path(agent.__file__).read_text()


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
    # The helper plus the evidence copy, which also writes the partial file.
    assert len(re.findall(r'sha256\(\);[^\n]*deadline=time\.monotonic\(\)\+',AGENT_SOURCE))==2
    for message in ('Vault verification budget exceeded','Evidence export exceeded its budget',
                    'Response verification budget exceeded','Published hash budget exceeded'):
        assert AGENT_SOURCE.count(message)==1
    assert AGENT_SOURCE.count('Staging hash budget exceeded')==2
    assert len(re.findall(r'=bounded_fd_sha256\(fd,',AGENT_SOURCE))==6
