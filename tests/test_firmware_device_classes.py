import time

import pytest
from sqlalchemy import select

from app import firmware_evidence as evidence
from app.db import Audit, Host, Job, Session
from tests.test_firmware_evidence import report
from tests.test_firmware_policy_store import HOST, PATH, save, seed
from tests.test_route_roles import session_for

ROOT = '/api/hosts/' + HOST + '/firmware/'
URL = ROOT + 'device-class'


def observe(*ids, version='1.2', plugin='nvme'):
    sample = report(*ids)
    sample['observed_at'] = time.time()
    sample['classification']['status'] = 'update_available'
    for device in sample['classification']['devices']:
        device.update(version=version, guids=['guid'], plugin=plugin, flags=[], status='update_available')
    with Session() as session:
        evidence.record_attempt(session, session.get(Host, HOST), sample, time.time())
        session.commit()


def context(admin):
    return admin.get(ROOT + 'snapshot').json()['policy_review']


def setup(admin):
    seed(HOST)
    layers = [{'scope': 'device_class', 'device_class': key, 'policy': {'min_version': minimum}}
              for key, minimum in [('old', '1.0'), ('new', '2.0')]]
    assert save(admin, layers).status_code == 200
    observe('a')
    return {'device_index': 0, 'saved_review': context(admin)['token'], 'device_class': 'new'}


def test_assignment_reports_and_revision(admin):
    body = setup(admin)
    url = '/api/firmware/compliance'
    assert admin.get(url).json()['items'][0]['reason'] == 'device_class_review_required'
    for changes in ({'device_index': 1}, {'device_class': 'missing'}, {'device_index': True}):
        assert admin.put(URL, json={**body, **changes}).status_code == 422
    saved = admin.put(URL, json=body)
    assert saved.status_code == 200, saved.text
    assert saved.json()['policy_review']['assignments'][0]['device_class'] == 'new'
    assert admin.put(URL, json=body).status_code == 409
    assert admin.get(PATH + '/preview', params={'host_id': HOST, 'saved_review': body['saved_review'],
                                                'device_index': 0}).status_code == 409
    page = admin.get(url).json()
    assert page['items'][0]['category'] == 'noncompliant'
    old = dict(body, saved_review=context(admin)['token'], device_class='old')
    assert admin.put(URL, json=old).status_code == 200
    changed = admin.get(url).json()
    assert changed['items'][0]['category'] == 'verified_compliant'
    assert page['page_revision'] != changed['page_revision']
    assert admin.put(URL, json=dict(body, saved_review=context(admin)['token'], device_class=None)).status_code == 200
    assert admin.get(url).json()['items'][0]['reason'] == 'device_class_review_required'
    with Session() as session:
        assert not session.scalar(select(Job))
        assert len(list(session.scalars(select(Audit).where(Audit.action == 'firmware device class')))) == 3


def test_assignment_survives_versions_only(admin):
    body = setup(admin)
    assert admin.put(URL, json=body).status_code == 200
    observe('a', version='1.5')
    assert context(admin)['assignments'][0]['device_class'] == 'new'
    observe('a', plugin='other')
    observe('a')
    assert context(admin)['assignments'][0]['device_class'] is None
    assert admin.put(URL, json=dict(body, saved_review=context(admin)['token'])).status_code == 200
    observe('b')
    observe('a')
    assert context(admin)['assignments'][0]['device_class'] is None
    observe('a', plugin=None)
    assert admin.put(URL, json=dict(body, saved_review=context(admin)['token'])).status_code == 422


@pytest.mark.parametrize('role', ['operator', 'viewer'])
def test_only_admin_can_assign(admin, role):
    body = setup(admin)
    assert session_for(admin, role).put(URL, json=body).status_code == 403


def test_partial_assignments_and_reenrollment(admin):
    body = setup(admin)
    observe('a', 'b')
    payload = dict(body, saved_review=context(admin)['token'])
    assert admin.put(URL, json=payload).status_code == 200
    page = admin.get('/api/firmware/compliance').json()
    assert page['items'][0]['reason'] == 'device_class_review_required'
    observe('b', 'a')
    assert [a['device_class'] for a in context(admin)['assignments']] == [None, 'new']
    old = context(admin)['token']
    with Session() as session:
        session.get(Host, HOST).lifecycle_revision = 'new-enrollment'
        session.commit()
    observe('b', 'a')
    assert admin.put(URL, json=dict(body, saved_review=old)).status_code == 409
    assert all(a['device_class'] is None for a in context(admin)['assignments'])
