"""Bounded negotiation between updated and legacy event endpoints."""
import base64
import json
from types import SimpleNamespace
import zlib

import pytest

from app import ssh
from target import bridge


def report():
    return {'events': [{'id': str(index), 'processes': [{'label':'π'*3000}]} for index in range(8)],
            'spool': {'pending': 10}}


@pytest.mark.parametrize('action', ['snapshot','events'])
@pytest.mark.parametrize('codec', ssh.event_codecs())
def test_bridge_negotiates_only_events(tmp_path,monkeypatch,action,codec):
    original = report()
    (tmp_path/'events.db').touch()
    monkeypatch.setattr(bridge,'ROOT',tmp_path)
    monkeypatch.setattr(bridge,'managed',lambda name:SimpleNamespace(pending_events=lambda:original))
    for request in ({'action':action},{'action':action,'event_codecs':['unknown']}):
        assert bridge.handle(request)==original
    reply = bridge.handle({'action':action,'event_codecs':[codec]})
    assert reply['event_frame']['codec']==codec
    assert reply['spool']==original['spool'] and 'events' not in reply
    assert ssh.decode_event_reply(reply,[codec])==original
    assert len(json.dumps(reply)) < len(json.dumps(original))//10
    with pytest.raises(ssh.RemoteProtocolError):
        ssh.decode_event_reply(reply,[])


@pytest.mark.parametrize('codec', ssh.event_codecs())
@pytest.mark.parametrize('problem', ['oversize','wire','ambiguous','version','length','trailing','truncated',
                                     'base64','boolean','wrong-type','extra-field','empty','too-many'])
def test_invalid_frame_fails_without_exposing_content(codec,problem):
    reply = bridge.event_reply({'event_codecs':[codec]},report())
    frame = reply['event_frame']
    binary = base64.b64decode(frame['data'])
    if problem == 'oversize':
        frame['size']=2*1024*1024+1
    elif problem == 'wire':
        frame['data']='A'*(1024*1024+1)
    elif problem == 'ambiguous':
        reply['events']=[]
    elif problem == 'version':
        frame['codec']='unknown'
    elif problem == 'length':
        frame['size']=8
    elif problem == 'trailing':
        frame['data']=base64.b64encode(binary*2).decode()
    elif problem == 'truncated':
        frame['data']=base64.b64encode(binary[:-1]).decode()
    elif problem == 'base64':
        frame['data']='private diagnostic!'
    elif problem == 'boolean':
        frame['size']=True
    elif problem == 'extra-field':
        frame['other']=1
    else:
        data = {'wrong-type':b'{}','empty':b'[]','too-many':json.dumps([{}]*9).encode()}[problem]
        if codec=='zstd-v1':
            from compression import zstd
            binary=zstd.compress(data)
        else:
            binary=zlib.compress(data)
        frame.update(size=len(data),data=base64.b64encode(binary).decode())
    with pytest.raises(ssh.RemoteProtocolError,match='^Invalid or oversized event frame$'):
        ssh.decode_event_reply(reply,[codec])


def test_old_reply_and_incompressible_payloads_stay_plain():
    import random
    request={'event_codecs':ssh.event_codecs()}
    assert ssh.decode_event_reply(report(),ssh.event_codecs())==report()
    for value in ('x', 'x'*(2*1024*1024), base64.b64encode(random.Random(123).randbytes(60000)).decode()):
        payload={'events':[{'value':value}]}
        assert bridge.event_reply(request,payload) is payload


def test_high_ratio_stream_has_hard_decoded_limit():
    data = zlib.compress(b'x'*(16*1024*1024))
    frame = {'codec':'zlib-v1','size':2*1024*1024,'data':base64.b64encode(data).decode()}
    with pytest.raises(ssh.RemoteProtocolError):
        ssh.decode_event_reply({'event_frame':frame},ssh.event_codecs())


def test_agent_without_stdlib_zstd_uses_negotiated_fallback(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules,'compression',None)
    original=report()
    reply=bridge.event_reply({'event_codecs':['zstd-v1','zlib-v1']},original)
    assert reply['event_frame']['codec']=='zlib-v1'
    assert ssh.decode_event_reply(reply,ssh.event_codecs())==original
    assert bridge.event_reply({'event_codecs':['zstd-v1']},original) is original
