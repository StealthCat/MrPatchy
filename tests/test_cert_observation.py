import base64
import json
import time
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app import cert_observation, cert_watch, ssh
from app.db import Audit, Host, Session, Setting
from tests.test_cert_expiry import KEY, pem
from tests.test_route_roles import session_for

PATH = '/etc/ssl/certs/site.pem'
SETTINGS = '/api/settings/certificate-watch'
URL = '/api/hosts/one/certificate-watch'


def setup_watch(admin):
    with Session() as s:
        s.add(Host(id='one',name='example',address='192.0.2.2',fingerprint='fixture'))
        s.commit()
    saved = admin.put(SETTINGS, json={'paths':[PATH]})
    assert saved.status_code == 200
    return {'expected_revision':saved.json()['revision']}


def reply(days):
    now = datetime.now(UTC)
    subject = x509.Name([])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(KEY.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=2))
            .not_valid_after(now+timedelta(days=days)).sign(KEY,hashes.SHA256()))
    return {'version':1,'certificates':[{'path':PATH,'status':'read','collected_at':time.time(),
            'content_b64':base64.b64encode(pem(cert)).decode(),'private':'SECRET'}]}


def test_expiry_rotation_and_no_content_retained(admin,monkeypatch):
    calls=[]
    responses=[reply(4),reply(40)]
    def collect(host,payload,**kwargs):
        assert host.id=='one' and kwargs=={'timeout':15,'lifecycle_blocking':False}
        assert payload=={'action':'cert-read','paths':[PATH]}
        calls.append(payload)
        return responses[len(calls)-1]
    monkeypatch.setattr(ssh,'call',collect)
    body=setup_watch(admin)
    assert admin.get(URL).json()['observations']['items'][0]['state']=='unknown'
    assert not calls
    first=admin.post(URL+'/check',json=body)
    assert first.json()['items'][0]['state']=='critical'
    second=admin.post(URL+'/check',json=body).json()
    assert second['items'][0]['state']=='valid' and second['items'][0]['change']=='rotated'
    assert second['history'][0]['rotations']==1 and not second['authorizes_change']
    assert len(calls)==2
    with Session() as s:
        h=s.get(Host,'one')
        watch=cert_watch.current(s)
        stale=cert_observation.read(s,h,watch,time.time()+3*86400)
        assert stale['items'][0]['state']=='unknown' and stale['items'][0]['reason']=='stale'
        text=json.dumps([s.get(Setting,cert_observation.key(h)).value,second,
                         [a.detail for a in s.query(Audit).all()]])
        assert 'SECRET' not in text and 'content_b64' not in text and responses[0]['certificates'][0]['content_b64'] not in text
        h.fingerprint='replacement'
        s.commit()
    assert not admin.get(URL).json()['observations']['history']


def test_revision_role_and_inactive_checks(admin,monkeypatch):
    body=setup_watch(admin)
    calls=[]
    monkeypatch.setattr(ssh,'call',lambda *a,**k:calls.append(a))
    assert admin.post(URL+'/check',json={**body,'paths':['/etc/other']}).status_code==422
    assert admin.post(URL+'/check',json={'expected_revision':'0'*64}).status_code==409
    for role in ('viewer','operator'):
        client=session_for(admin,role)
        assert client.get(URL).status_code==403
        assert client.post(URL+'/check',json=body).status_code==403
    with Session() as s:
        s.get(Host,'one').enabled=False
        s.commit()
    assert admin.post(URL+'/check',json=body).status_code==409
    assert not calls


def test_failed_read_replaces_good_and_bounds_history(admin,monkeypatch):
    body=setup_watch(admin)
    monkeypatch.setattr(ssh,'call',lambda *a,**k:reply(50))
    assert admin.post(URL+'/check',json=body).json()['items'][0]['state']=='valid'
    def fail(*args,**kwargs):
        raise TimeoutError('SECRET')
    monkeypatch.setattr(ssh,'call',fail)
    for _ in range(cert_observation.HISTORY):
        response=admin.post(URL+'/check',json=body)
        assert 'SECRET' not in response.text
    assert response.json()['items'][0]['state']=='unknown'
    assert len(response.json()['history'])==cert_observation.HISTORY


def test_edit_during_collection_discards_result(admin,monkeypatch):
    body=setup_watch(admin)
    def change(*a,**kw):
        with Session() as s:
            cert_watch.save(s,cert_watch.WatchInput(paths=[]),'admin')
            s.commit()
        return reply(60)
    monkeypatch.setattr(ssh,'call',change)
    assert admin.post(URL+'/check',json=body).status_code==409
    assert not admin.get(URL).json()['observations']['items']


def test_bridge_permission_private_and_malformed_are_unknown():
    from app import cert_expiry
    from target import bridge
    now=time.time()
    base={'collected_at':now,'path':PATH}
    for status, details, reason in (
        ('permission_denied', {}, 'permission_denied'),
        ('read', bridge._cert_content(b'-----BEGIN PRIVATE KEY-----\nSECRET'), 'private_key_present'),
        ('read', bridge._cert_content(b'unrelated SECRET'), 'unparseable'),
        ('collection_failed', {'detail':'SECRET'}, 'collection_failed'),
    ):
        payload={'version':1,'certificates':[{**base,'status':status,**details}]}
        result,=cert_expiry.classify_bridge(payload,[PATH],now=now)
        assert result['state']=='unknown' and result['reason']==reason and 'SECRET' not in repr(result)
    payload=reply(60)
    payload['version']=True
    assert cert_expiry.classify_bridge(payload,[PATH],now=now)[0]['state']=='unknown'
