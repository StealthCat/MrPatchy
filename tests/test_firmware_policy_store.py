"""Persisted firmware policy layers and effective-policy preview (#1962)."""
import json
import time

import pytest
from sqlalchemy import select

from app import firmware_policy_store as store
from app.db import Audit, Host, Job, Session, Setting
from tests.test_route_roles import session_for

PATH = '/api/firmware/policies'
HOST, OTHER = 'fw-host-1', 'fw-host-2'
DAY = 86400


def seed(*ids, deleted=()):
    with Session() as s:
        for host_id in ids:
            s.add(Host(id=host_id, name=host_id, address='192.0.2.1', fingerprint='',
                       deleted_at=time.time() if host_id in deleted else 0))
        s.commit()


def save(client, layers, revision=''):
    return client.put(PATH, json={'layers': layers, 'expected_revision': revision})


def preview(client, host_id=HOST, device_class='', installed=None):
    params = {'host_id': host_id, 'device_class': device_class}
    if installed is not None:
        params['installed_version'] = installed
    return client.get(PATH + '/preview', params=params)


def fields(response):
    assert response.status_code == 422, response.text
    return {e['field']: e['message'] for e in response.json()['detail']['errors']}


def unattended(**extra):
    return {'enabled': True, 'devices': ['dev-1'], 'releases': ['rel-1'], 'actions': ['install'],
            'expires_at': time.time() + DAY, **extra}


def test_pure_validation_rejects_invalid_versions_expired_exceptions_and_unbounded_opt_in():
    now = time.time()
    with pytest.raises(store.FieldErrors) as error:
        store.clean_policy({'min_version': '1.x', 'pin_version': 'latest', 'reboot_rule': 'always',
                            'exception': {'expires_at': now - 1, 'reason': 'late'},
                            'unattended': {'enabled': True, 'devices': ['a'], 'actions': ['install'],
                                           'expires_at': now + 60},
                            'excluded': 'yes', 'deferred_until': float('inf'), 'bogus': 1}, now)
    found = {e['field'] for e in error.value.errors}
    assert found == {'policy.min_version', 'policy.pin_version', 'policy.reboot_rule',
                     'policy.exception.expires_at', 'policy.unattended.releases', 'policy.excluded',
                     'policy.deferred_until', 'policy.bogus'}
    with pytest.raises(store.FieldErrors) as error:
        store.clean_policy({'min_version': '2.0', 'pin_version': '1.9'}, now)
    assert error.value.errors == [{'field': 'policy.pin_version', 'message': 'is below min_version'}]
    with pytest.raises(store.FieldErrors):  # implicit opt-in is never accepted
        store.clean_policy({'unattended': {'devices': ['a'], 'releases': ['b'], 'actions': ['install'],
                                           'expires_at': now + 60}}, now)
    with pytest.raises(store.FieldErrors):  # only stage/install can be opted in
        store.clean_policy({'unattended': unattended(actions=['flash-anything'])}, now)
    with pytest.raises(store.FieldErrors):  # huge ints are invalid, not OverflowError
        store.clean_policy({'deferred_until': 10 ** 400}, now)
    clean = store.clean_policy({'min_version': ' 1.2 ', 'unattended': {'enabled': False}}, now)
    assert clean == {'min_version': '1.2', 'unattended': {'enabled': False}}


def test_admin_saves_layers_with_revision_audit_and_no_jobs(admin):
    seed(HOST)
    with Session() as s:
        jobs = list(s.scalars(select(Job.id)))
    assert admin.get(PATH).json()['layers'] == [] and admin.get(PATH).json()['revision'] == ''
    layers = [
        {'scope': 'host', 'host_id': HOST, 'policy': {'pin_version': '1.4'}},
        {'scope': 'fleet', 'policy': {'min_version': '1.2', 'reboot_rule': 'allow'}, 'note': ' baseline '},
        {'scope': 'device_class', 'device_class': 'UEFI_Capsule', 'policy': {'min_version': '1.3'}},
    ]
    response = save(admin, layers)
    assert response.status_code == 200, response.text
    view = response.json()
    assert [layer['key'] for layer in view['layers']] == ['fleet', 'class:uefi_capsule', 'host:' + HOST]
    assert view['layers'][0]['note'] == 'baseline' and view['layers'][0]['owner'] == 'admin'
    assert abs(view['as_of'] - time.time()) < 60
    assert view['policy_valid'] and view['servers'] == {HOST: HOST} and view['revision']
    assert save(admin, layers).status_code == 409  # stale (empty) revision
    # Delete the host layer and change the fleet layer in one revisioned write.
    updated = [{'scope': 'fleet', 'policy': {'min_version': '1.3'}},
               {'scope': 'device_class', 'device_class': 'uefi_capsule', 'policy': {'min_version': '1.3'}}]
    second = save(admin, updated, view['revision'])
    assert second.status_code == 200 and [l['key'] for l in second.json()['layers']] == ['fleet', 'class:uefi_capsule']
    with Session() as s:
        entries = [json.loads(a.detail) for a in s.scalars(select(Audit).where(Audit.action == 'firmware policy').order_by(Audit.id))]
        assert list(s.scalars(select(Job.id))) == jobs
    assert [e['actor'] for e in entries] == ['admin', 'admin']
    assert entries[0]['before'] == [] and entries[0]['changes']['added'] == ['class:uefi_capsule', 'fleet', 'host:' + HOST]
    assert entries[1]['before'] == entries[0]['after']
    assert entries[1]['changes'] == {'added': [], 'changed': ['fleet'], 'removed': ['host:' + HOST]}
    assert entries[1]['after'][0]['policy'] == {'min_version': '1.3'}


def test_invalid_writes_return_field_errors_and_leave_policy_unchanged(admin):
    seed(HOST, OTHER, deleted={OTHER})
    assert save(admin, [{'scope': 'fleet', 'policy': {'min_version': '1.0'}}]).status_code == 200
    revision = admin.get(PATH).json()['revision']
    bad = [
        {'scope': 'fleet', 'policy': {'min_version': 'one'}},
        {'scope': 'host', 'host_id': OTHER, 'policy': {}},
        {'scope': 'host', 'host_id': 'missing', 'policy': {}},
        {'scope': 'device_class', 'policy': {}},
        {'scope': 'fleet', 'host_id': HOST, 'policy': {'exception': {'expires_at': 1, 'reason': 'old'}}},
        {'scope': 'galaxy', 'policy': {}},
    ]
    errors = fields(save(admin, bad, revision))
    assert set(errors) == {'layers[0].policy.min_version', 'layers[1].host_id', 'layers[2].host_id',
                           'layers[3].device_class', 'layers[4].host_id', 'layers[4].policy.exception.expires_at',
                           'layers[5].scope'}
    assert 'deleted' in errors['layers[1].host_id']
    dup = fields(save(admin, [{'scope': 'fleet', 'policy': {}}, {'scope': 'fleet', 'policy': {}}], revision))
    assert dup == {'layers[1]': 'duplicates another layer for fleet'}
    assert admin.get(PATH).json()['revision'] == revision
    with Session() as s:
        assert len(list(s.scalars(select(Audit).where(Audit.action == 'firmware policy')))) == 1


def test_saved_device_preview_checks_enrollment_age_and_policy_revision(admin):
    from app import firmware_evidence
    from app.db import HostFirmware
    from tests.test_firmware_evidence import report

    seed(HOST, OTHER)
    layers = [{'scope': 'fleet', 'policy': {'min_version': '1.0'}},
              {'scope': 'device_class', 'device_class': 'nvme', 'policy': {'min_version': '2.0'}},
              {'scope': 'host_device_class', 'host_id': OTHER, 'device_class': 'hidden',
               'policy': {'min_version': '3.0'}}]
    assert save(admin, layers).status_code == 200
    with Session() as s:
        sample = report('dev-a', 'dev-b')
        sample['observed_at'] = time.time()
        first, second = sample['classification']['devices']
        first.update(version='1.3', flags=[], status='update_available')
        second.update(version='2.5', flags=[], status='pending_activation', update_state='pending')
        firmware_evidence.record(s, s.get(Host, HOST), sample, time.time())
        s.commit()
    url = '/api/hosts/' + HOST + '/firmware/snapshot'
    context = admin.get(url).json()['policy_review']
    assert context['classes'] == ['nvme']
    params = dict(host_id=HOST, saved_review=context['token'], device_index=0)

    def check(**changes):
        return admin.get(PATH + '/preview', params={**params, **changes})

    assert check().json()['assessment']['category'] == 'verified_compliant'
    result = check(device_class='nvme').json()
    assert result['assessment']['category'] == 'noncompliant'
    assert result['installed_version'] == '1.3'
    assert check(device_index=1).json()['assessment']['category'] == 'pending_activation'
    assert check(host_id=OTHER).status_code == 409
    for changes in ({'device_index': 2}, {'device_index': -1}, {'installed_version': '9.0'},
                    {'device_class': 'hidden'}, {'saved_review': ''}):
        assert check(**changes).status_code == 422
    assert save(admin, [], result['revision']).status_code == 200
    assert check().status_code == 409
    params['saved_review'] = admin.get(url).json()['policy_review']['token']
    assert check().json()['assessment']['category'] == 'no_policy'
    with Session() as s:
        assert not s.scalar(select(Job))
        row = s.get(HostFirmware, HOST)
        row.collected -= 10 * DAY
        s.commit()
    assert check().status_code == 409
    assert not admin.get(url).json().get('policy_review')


def test_preview_shows_inheritance_conflicts_and_unrecognized_versions(admin):
    seed(HOST, OTHER)
    layers = [
        {'scope': 'fleet', 'policy': {'min_version': '1.2', 'reboot_rule': 'manual'}},
        {'scope': 'device_class', 'device_class': 'nvme', 'policy': {'min_version': '2.0'}},
        {'scope': 'host', 'host_id': HOST, 'policy': {'reboot_rule': 'allow'}},
        {'scope': 'host_device_class', 'host_id': HOST, 'device_class': 'nvme',
         'policy': {'pin_version': '2.1', 'unattended': unattended()}},
    ]
    assert save(admin, layers).status_code == 200
    result = preview(admin, HOST, 'NVMe', '2.1').json()
    assert [l['layer'] for l in result['layers_applied']] == ['fleet', 'class:nvme', 'host:' + HOST,
                                                               'host:' + HOST + '/class:nvme']
    assert result['effective']['sources'] == {'min_version': 'class:nvme', 'reboot_rule': 'host:' + HOST,
                                              'pin_version': 'host:' + HOST + '/class:nvme'}
    assert result['layers_applied'][0]['won'] == [] and result['layers_applied'][1]['won'] == ['min_version']
    assert result['evaluation']['state'] == 'compliant' and result['conflicts'] == []
    assert result['unattended_authorized_by_policy'] is True
    # The opt-in is never inherited by another server or device class.
    other = preview(admin, OTHER, 'nvme', '2.1').json()
    assert other['unattended_authorized_by_policy'] is False and other['effective']['unattended']['reason'] == 'not_opted_in'
    assert preview(admin, HOST, 'uefi_capsule').json()['unattended_authorized_by_policy'] is False
    # Unrecognized installed versions never meet a minimum.
    for version in ('2.1-beta', 'unknown', ''):
        assert preview(admin, OTHER, 'nvme', version).json()['evaluation']['state'] == 'unknown_version'
    assert preview(admin, OTHER, 'nvme', '1.9').json()['evaluation']['reasons'] == ['below_minimum']
    # A stored contradiction across layers (pin below an inherited minimum) is a conflict.
    revision = admin.get(PATH).json()['revision']
    assert save(admin, layers[:2] + [{'scope': 'host', 'host_id': OTHER, 'policy': {'pin_version': '1.5'}}],
                revision).status_code == 200
    conflict = preview(admin, OTHER, 'nvme', '1.5').json()
    assert conflict['conflicts'] == ['pin_below_minimum'] and not conflict['evaluation']['compliant']
    assert preview(admin, 'missing').status_code == 404
    assert preview(admin, HOST, installed='1.0').json()['evaluation']['state'] == 'noncompliant'
    with Session() as s:
        s.merge(Setting(key=store.KEY, value={'layers': []}))
        s.commit()
    assert preview(admin, HOST, installed='9.9').json()['evaluation']['state'] == 'no_policy'


def test_unattended_stays_off_and_package_settings_never_grant_firmware_actions(admin):
    seed(HOST)
    with Session() as s:
        # Package schedules, windows and approvals exist but are never consulted.
        s.merge(Setting(key='window:' + HOST, value={'windows': [{'days': [0, 1, 2, 3, 4, 5, 6], 'start': '00:00', 'end': '23:59'}]}))
        s.merge(Setting(key='schedule:' + HOST, value={'enabled': True, 'auto_approve': True}))
        s.commit()
    assert save(admin, [{'scope': 'fleet', 'policy': {'min_version': '1.0'}}]).status_code == 200
    result = preview(admin, HOST, 'nvme', '1.0').json()
    assert result['unattended_authorized_by_policy'] is False
    assert result['effective']['unattended']['reason'] == 'not_opted_in'
    # A broader opt-in does not survive an explicit narrower opt-out.
    revision = admin.get(PATH).json()['revision']
    assert save(admin, [{'scope': 'fleet', 'policy': {'unattended': unattended()}},
                        {'scope': 'host', 'host_id': HOST, 'policy': {'unattended': {'enabled': False}}}],
                revision).status_code == 200
    assert preview(admin, HOST, 'nvme').json()['unattended_authorized_by_policy'] is False


def test_malformed_saved_policy_fails_closed_and_can_be_replaced(admin):
    seed(HOST)
    with Session() as s:
        s.merge(Setting(key=store.KEY, value={'layers': [{'scope': 'fleet'}]}))
        s.commit()
    view = admin.get(PATH).json()
    assert view['policy_valid'] is False and view['layers'] == [] and 'malformed' in view['error']
    result = preview(admin, HOST, 'nvme', '9.9').json()
    assert result['conflicts'] == ['stored_policy_malformed'] and result['unattended_authorized_by_policy'] is False
    assert result['evaluation']['compliant'] is False
    repaired = save(admin, [{'scope': 'fleet', 'policy': {'min_version': '1.0'}}], view['revision'])
    assert repaired.status_code == 200 and repaired.json()['policy_valid'] is True



def channel_layers(count, channels, tag='a'):
    """Device-class layers whose approved channels are maximal 128-character names."""
    return [{'scope': 'device_class', 'device_class': f'class-{index}',
             'policy': {'approved_channels': [f'{tag}{index}-{n:03d}'.ljust(128, 'x') for n in range(channels)]}}
            for index in range(count)]


def audit_rows():
    with Session() as s:
        return [row.detail for row in s.scalars(select(Audit).where(Audit.action == 'firmware policy').order_by(Audit.id))]


def test_oversized_policy_is_rejected_before_commit_with_the_documented_limit(admin):
    """#2458: six maximal channel layers used to save, then fail on MySQL with errno 1406 on replacement."""
    first = save(admin, channel_layers(2, 20))
    assert first.status_code == 200
    revision, audits = first.json()['revision'], audit_rows()
    response = save(admin, channel_layers(6, 64, 'b'), revision)
    message = fields(response)['layers']
    assert f'limit is {store.MAX_POLICY_BYTES} bytes' in message and 'audit record' in message
    assert admin.get(PATH).json()['revision'] == revision and audit_rows() == audits


def test_replacing_a_policy_at_the_size_limit_keeps_a_complete_audit_record(admin):
    """A maximal document replaced by another maximal document stores whole on SQLite and MySQL TEXT."""
    def largest(tag):
        for channels in range(64, 0, -1):
            try:
                store.clean_layers(channel_layers(4, channels, tag), 'admin', time.time())
            except store.FieldErrors:
                continue
            return channel_layers(4, channels, tag)
    first = save(admin, largest('a'))
    assert first.status_code == 200
    second = save(admin, largest('b'), first.json()['revision'])
    assert second.status_code == 200
    detail = audit_rows()[-1]
    assert store.MAX_POLICY_BYTES * 2 < len(detail.encode()) <= store.AUDIT_DETAIL_MAX_BYTES
    record = json.loads(detail)
    with Session() as s:
        stored = s.get(Setting, store.KEY).value['layers']
    assert record['after'] == stored and record['before'] != stored and len(record['before']) == 4
    assert record['changes'] == {'added': [], 'removed': [], 'changed': [f'class:class-{i}' for i in range(4)]}
    assert record['previous_revision'] == first.json()['revision']


def test_an_audit_record_over_the_text_limit_is_rejected_without_writing(admin, monkeypatch):
    """The final guard measures the exact record; it never truncates audit evidence or raises a 500."""
    monkeypatch.setattr(store, 'MAX_POLICY_BYTES', 10 ** 6)
    first = save(admin, channel_layers(4, 64))
    assert first.status_code == 200
    revision, audits = first.json()['revision'], audit_rows()
    response = save(admin, channel_layers(4, 64, 'b'), revision)
    assert f'limit is {store.AUDIT_DETAIL_MAX_BYTES} bytes' in fields(response)['layers']
    with Session() as s:
        assert s.get(Setting, store.KEY).value['layers'][0]['policy']['approved_channels'][0].startswith('a0-')
    assert admin.get(PATH).json()['revision'] == revision and audit_rows() == audits
    removed = save(admin, [], revision)  # deleting layers stays possible: the record shrinks
    assert removed.status_code == 200 and json.loads(audit_rows()[-1])['after'] == []

def test_orphaned_host_layers_are_reported(admin):
    seed(HOST)
    assert save(admin, [{'scope': 'host', 'host_id': HOST, 'policy': {'min_version': '1.0'}}]).status_code == 200
    with Session() as s:
        s.get(Host, HOST).deleted_at = time.time()
        s.commit()
    view = admin.get(PATH).json()
    assert view['orphaned'] == ['host:' + HOST] and view['servers'] == {}
    assert preview(admin, HOST).status_code == 404


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_non_administrators_get_403(admin, role):
    seed(HOST)
    user = session_for(admin, role)
    assert user.get(PATH).status_code == 403
    assert save(user, [{'scope': 'fleet', 'policy': {}}]).status_code == 403
    assert preview(user).status_code == 403
    with Session() as s:
        assert s.get(Setting, store.KEY) is None


def test_compliance_page_uses_only_current_saved_evidence(admin, monkeypatch):
    from app import firmware_evidence, ssh
    from app.db import HostFirmware
    from tests.test_firmware_evidence import report
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('Saved reports must not contact a host'))
    url = '/api/firmware/compliance'
    seed(HOST, OTHER, 'removed', 'disabled', deleted=('removed',))
    layers = [{'scope':'fleet','policy':{'min_version':'2.0'}}]
    assert save(admin,layers).status_code == 200
    with Session() as s:
        s.get(Host,'disabled').enabled = False
        sample = report('internal-device-id')
        sample['observed_at'] = time.time()
        sample['classification']['status'] = 'update_available'
        sample['classification']['devices'][0].update(version='1.0',flags=[],status='update_available')
        firmware_evidence.record(s,s.get(Host,HOST),sample,time.time())
        s.commit()
    assert admin.get(url,params={'limit':21}).status_code == 422
    page = admin.get(url).json()
    assert page['coverage']['missing'] == [OTHER] and not page['complete']
    assert not page['authorizes_firmware_operation']
    assert page['host_counts']['noncompliant'] == page['host_counts']['stale_unknown'] == 1
    assert sum(page['device_counts'].values()) == page['device_counts']['noncompliant'] == 1
    assert 'internal-device-id' not in str(page)
    assert page['format'] == 'mrpatchy.firmware-compliance-page.v1'
    assert page['limit'] == 20 and page['offset'] == 0
    assert admin.get(url).json()['page_revision'] == page['page_revision']
    with Session() as s:
        s.get(Host, OTHER).lifecycle_revision = 'fresh-enrollment'
        s.commit()
    rebound = admin.get(url).json()
    assert rebound['items'] == page['items']
    assert rebound['page_revision'] != page['page_revision']
    first = admin.get(url,params={'limit':1}).json()
    assert first['more'] and first['complete']
    assert first['page_revision'] != rebound['page_revision']
    assert admin.get(url,params={'limit':1,'offset':1}).json()['items'][0]['reason'] == 'not_collected'
    layers.append({'scope':'device_class','device_class':'nvme','policy':{'min_version':'3.0'}})
    assert save(admin,layers,page['policy_revision']).status_code == 200
    assert admin.get(url).json()['items'][0]['reason'] == 'device_class_review_required'
    with Session() as s:
        s.get(HostFirmware,HOST).collected -= 10*DAY
        s.commit()
    assert admin.get(url).json()['items'][0]['reason'] == 'snapshot_expired'
    with Session() as s:
        s.get(Host,HOST).lifecycle_revision = 'new-enrollment'
        s.commit()
    item = admin.get(url).json()['items'][0]
    assert item['reason'] == 'not_collected' and not item['collected']
