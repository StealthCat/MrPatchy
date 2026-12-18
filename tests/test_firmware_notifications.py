import time

from sqlalchemy import select

from app import firmware_evidence, firmware_notifications as alerts, notifications
from app.db import Host, HostFirmware, Job, Session
from app.identity import User
from tests.test_firmware_evidence import report
from tests.test_firmware_policy_store import HOST, save, seed


def events(user='admin'):
    with Session() as s:
        return {item['kind']: item for item in notifications.list_for_user(s, user, include_dismissed=True)
                if item['source'] == 'firmware'}


def observe(state, urgency='high', version='2.0', age=0):
    now = time.time()
    sample = report('private-device')
    sample['observed_at'] = now-age
    device = sample['classification']['devices'][0]
    device.update(status=state, available_releases=[{'urgency': urgency, 'version': version,
                                                     'remote':'private-provider'}])
    with Session() as s:
        firmware_evidence.record_attempt(s, s.get(Host, HOST), sample if state else None, now)
        s.commit()


def test_offer_visibility_revisions_and_unknowns(admin):
    seed(HOST)
    with Session() as s:
        s.add(User(username='op', password='x', role='operator'))
        s.commit()
    observe('update_available', 'low')
    observe('update_available', age=10**7)
    assert not events()
    for _ in range(2):
        observe('update_available', 'critical')
    item = events()['important-offers']
    assert item['severity'] == 'critical' and item['revision'] == 1
    assert not events('op') and 'private-' not in str(item)
    for state in (None, 'disconnected', 'stale_unknown', 'blocked_requirements'):
        observe(state, urgency='low')
        assert events()['important-offers']['revision'] == 1
    observe('blocked_requirements', 'high', '3.0')
    assert events()['important-offers']['revision'] == 2
    observe('verified_current')
    observe('verified_current')
    assert events()['important-offers']['revision'] == 3
    assert events()['important-offers']['lifecycle'] == 'resolved'
    observe('update_available')
    assert events()['important-offers']['revision'] == 4


def test_pending_is_not_installation_proof(admin):
    seed(HOST)
    observe('pending_activation')
    observe('pending_activation')
    item = events()['pending-activation']
    assert item['revision'] == 1
    observe('verified_current')
    assert events()['pending-activation']['lifecycle'] == 'resolved'
    with Session() as s:
        assert not s.scalar(select(Job.id))


def test_publication_failure_does_not_lose_inventory(admin, monkeypatch):
    seed(HOST)
    def fail(*args, **kwargs):
        raise RuntimeError('notification unavailable')
    monkeypatch.setattr(notifications, 'publish', fail)
    observe('pending_activation')
    with Session() as s:
        assert s.get(HostFirmware, HOST).outcome == 'ok'
    assert not events()


def test_policy_expiration_deduplicates_without_exposing_free_text(admin):
    expiry = time.time()+3600
    policy = {'exception': {'expires_at':expiry, 'reason':'private admin note'}}
    response = save(admin, [{'scope':'fleet','policy':policy}])
    assert response.status_code == 200
    alerts.tick(expiry-1)
    assert not events()
    alerts.tick(expiry+1)
    alerts.tick(expiry+2)
    item = events()['expired-exceptions']
    assert item['revision'] == 1 and 'private' not in str(item)
    assert save(admin, [], response.json()['revision']).status_code == 200
    alerts.tick(expiry+3)
    assert events()['expired-exceptions']['lifecycle'] == 'resolved'
