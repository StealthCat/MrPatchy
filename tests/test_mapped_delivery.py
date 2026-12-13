import json
from types import SimpleNamespace

from app import alert_mappings, operations
from app.db import Audit, Session, Setting
from app.operations import Alert
from app.security import seal

URL = '/api/operations/notifications'
MAPPING = [{'target': 'external_id', 'source': 'event_id'}, {'target': 'details', 'source': 'message'},
           {'target': 'team', 'literal': 'OPS'}]
CONFIG = {'enabled': True, 'url': 'https://example.test/receiver', 'mapping': MAPPING}


def seed(admin):
    assert admin.put(URL, json={**CONFIG, 'token': 'TOKEN'}).status_code == 200
    with Session() as s:
        s.add(Alert(id='one', host_id='node', kind='stale', message='event', created=100.5))
        s.commit()


def test_preserve_clear_and_refuse_invalid_mapping(admin):
    seed(admin)
    for invalid in [[], MAPPING[1:], MAPPING+[{'target':'bad','source':'TOKEN'}]]:
        response = admin.put(URL, json={**CONFIG, 'mapping': invalid})
        assert response.status_code == 400 and 'TOKEN' not in response.text
    assert admin.put(URL, json={'url':CONFIG['url']}).status_code == 200
    assert admin.get(URL).json()['mapping'] == MAPPING
    assert admin.put(URL, json={'url':'https://different.test', 'clear_token':True}).status_code == 409
    assert admin.put(URL, json={**CONFIG, 'mapping':None}).status_code == 200
    assert 'mapping' not in admin.get(URL).json() and 'TOKEN' not in admin.get(URL).text
    with Session() as s:
        rows = s.query(Audit).filter_by(action='webhook mapping changed').all()
        assert len(rows)==2 and all('TOKEN' not in r.detail and 'OPS' not in r.detail for r in rows)


def test_timeout_then_retry_deduplicates_at_receiver(admin, monkeypatch):
    seed(admin)
    received = {}
    calls = []
    def post(url, **kw):
        assert url == CONFIG['url'] and kw['follow_redirects'] is False
        event = kw['headers']['Idempotency-Key']
        assert event == kw['json']['external_id'] == alert_mappings.event_id('one',100.5)
        assert alert_mappings.is_own_event(kw['json'])
        assert kw['json']['details']=='event' and kw['json']['team']=='OPS'
        assert 'TOKEN' not in repr(kw['json'])
        calls.append(event)
        received.setdefault(event, kw['json'])
        if len(calls)==1:
            raise TimeoutError('TOKEN')
        return SimpleNamespace(raise_for_status=lambda: None)
    monkeypatch.setattr(operations.httpx,'post',post)
    operations.deliver_one()
    with Session() as s:
        alert = s.get(Alert,'one')
        assert alert.error=='TimeoutError' and not alert.notified
        alert.attempted=0
        s.commit()
    operations.deliver_one()
    operations.deliver_one()
    assert len(calls)==2 and len(received)==1
    with Session() as s:
        assert s.get(Alert,'one').notified


def test_old_success_cannot_acknowledge_reopened_alert(admin, monkeypatch):
    seed(admin)
    def post(url, **kw):
        with Session() as s:
            alert = s.get(Alert,'one')
            alert.created = 102.5
            alert.attempts = alert.attempted = 0
            s.commit()
        return SimpleNamespace(raise_for_status=lambda: None)
    monkeypatch.setattr(operations.httpx,'post',post)
    operations.deliver_one()
    with Session() as s:
        assert not s.get(Alert,'one').notified


def test_invalid_stored_mapping_never_falls_back_to_unmapped_delivery(admin, monkeypatch):
    seed(admin)
    with Session() as s:
        s.get(Setting,'notifications').value={'encrypted':seal(json.dumps({**CONFIG,'mapping':[]}))}
        s.commit()
    calls=[]
    monkeypatch.setattr(operations.httpx,'post',lambda *a, **kw:calls.append(kw))
    operations.deliver_one()
    with Session() as s:
        assert not calls and s.get(Alert,'one').error=='InvalidWebhookMapping'


def test_loopback_receiver_and_reentrant_delivery(admin, monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seed(admin)
    events = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            events.append((self.headers.get('Idempotency-Key'), payload))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(('127.0.0.1', 0), Receiver) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with operations.httpx.Client(trust_env=False) as client:
            def loopback(url, **kwargs):
                assert url == CONFIG['url']
                # A second dispatcher must see the first worker's claim.
                operations.deliver_one()
                return client.post(f'http://127.0.0.1:{server.server_port}/', **kwargs)
            monkeypatch.setattr(operations.httpx, 'post', loopback)
            try:
                operations.deliver_one()
            finally:
                server.shutdown()
                thread.join(timeout=5)
    assert len(events) == 1
    key, body = events[0]
    assert key == body['external_id'] and alert_mappings.is_own_event(body)
    with Session() as s:
        assert s.get(Alert, 'one').notified


def test_exhausted_alert_remains_visible_without_blocking_later_delivery(admin, monkeypatch):
    seed(admin)
    with Session() as s:
        s.get(Alert,'one').attempts=19
        s.commit()
    calls=[]
    def post(url, **kw):
        calls.append(kw['json']['details'])
        raise TimeoutError('TOKEN')
    monkeypatch.setattr(operations.httpx,'post',post)
    operations.deliver_one()
    with Session() as s:
        s.get(Alert,'one').attempted=0
        for n in range(201):
            s.add(Alert(id='done-'+str(n),host_id='node',kind='stale',message='old',attempts=20))
        s.add(Alert(id='later',host_id='node',kind='stale',message='next',attempted=1))
        s.commit()
    operations.deliver_one()
    assert calls==['event','next']
    pending=admin.get('/api/operations/alert-delivery/pending').json()
    assert pending['mapped_attempt_limit']==20 and pending['total']==203
    with Session() as s:
        row=s.get(Alert,'one')
        assert row.attempts==20 and row.error=='TimeoutError' and not row.notified
    assert operations.mapping_limit({'channel':'smtp'}) is None
    assert operations.mapping_limit({'channel':'webhook'}) is None
