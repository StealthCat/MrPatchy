"""Enrollment, live evidence and stale reviewer boundaries for HSI approvals."""
import json
import time

import pytest

from app import ssh
from app.db import Audit, Host, Session, Setting
from tests.test_firmware_collection import seed
from tests.test_firmware_hsi import fixture

URL = '/api/hosts/fw-host/firmware/security'


@pytest.fixture
def live(admin, monkeypatch):
    seed()
    raw = dict(version=1, tool_present=True, exit_code=0, hsi='HSI:1!', fwupd_version='2.0.1',
               payload=json.loads(fixture('1.9.16')))

    def read(host, request, **kwargs):
        assert request == {'action': 'firmware-security'}
        return {'observed_at': time.time(), **raw}

    monkeypatch.setattr(ssh, 'call', read)
    return raw


def read(admin):
    response = admin.get(URL)
    assert response.status_code == 200, response.text
    return response.json()


def approval(report):
    assert report['review']
    return dict(review=report['review'], reviewed_at=report['reviewed_at'], reason='Reviewed manually')


def test_explicit_baseline_and_rule_drift(admin, live):
    first = read(admin)
    assert first['baseline'] is None and first['comparison']['status'] == 'no_baseline'
    with Session() as session:
        assert not session.get(Setting, 'firmware-hsi:fw-host')
    save = URL + '/baseline'
    response = admin.put(save, json=approval(first))
    assert response.json() == {'saved': True, 'authorizes_change': False}, response.text
    assert admin.put(save, json=approval(first)).status_code == 409
    saved = read(admin)
    assert saved['comparison']['status'] == 'unchanged'
    assert saved['baseline']['reason'] == 'Reviewed manually'
    item = live['payload']['SecurityAttributes'][0]
    item['Version'] = '3.0'
    assert admin.put(save, json=approval(saved)).status_code == 409
    diff = read(admin)['comparison']
    assert diff['status'] == 'drifted' and diff['requires_review']
    assert any(c['rule_changed'] for c in diff['changes'])
    item.update(Flags=[], HsiResult='not-enabled')
    drift = read(admin)
    assert drift['comparison']['counts']['regressed'] == 1
    assert admin.put(save, json=approval(drift)).status_code == 200
    assert read(admin)['comparison']['status'] == 'unchanged'
    with Session() as session:
        events = session.query(Audit).filter(Audit.action.like('firmware.hsi_baseline.%')).order_by(Audit.id).all()
        assert [event.action.split('.')[-1] for event in events] == ['create', 'reset']
        first, second = [json.loads(event.detail) for event in events]
        assert second['previous_revision'] == first['revision']
        assert second['replaces'] == first['digest'] and second['previous_counts']['regressed'] == 1


def test_stale_and_changed_enrollment(admin, live):
    data = approval(read(admin))
    save = URL + '/baseline'
    assert admin.put(save, json=dict(data, reason='  ')).status_code == 422
    assert admin.put(save, json=dict(data, reviewed_at=data['reviewed_at'] - 600)).status_code == 409
    assert admin.put(save, json=dict(data, actor='other')).status_code == 422
    with Session() as session:
        session.get(Host, 'fw-host').fingerprint = 'replacement'
        session.commit()
    assert admin.put(save, json=data).status_code == 409
    assert admin.put(save, json=approval(read(admin))).status_code == 200
    with Session() as session:
        session.get(Host, 'fw-host').lifecycle_revision = 'new'
        session.commit()
    assert read(admin)['baseline'] is None
    live['observed_at'] = time.time() - 310
    assert read(admin)['review'] is None
    live['exit_code'] = 2
    assert read(admin)['review'] is None


def test_changed_during_recheck_cannot_attach_to_new_enrollment(admin, live, monkeypatch):
    data = approval(read(admin))
    original = ssh.call

    def replace(host, request, **kwargs):
        with Session() as session:
            session.get(Host, host.id).fingerprint = 'new fingerprint'
            session.commit()
        return original(host, request, **kwargs)

    monkeypatch.setattr(ssh, 'call', replace)
    assert admin.put(URL + '/baseline', json=data).status_code == 409
    with Session() as session:
        assert not session.get(Setting, 'firmware-hsi:fw-host')


def test_approval_does_not_survive_reverted_replacement(admin, live):
    save = URL + '/baseline'
    assert admin.put(save, json=approval(read(admin))).status_code == 200
    previous = approval(read(admin))
    assert admin.put(save, json=previous).status_code == 200
    assert admin.put(save, json=previous).status_code == 409
    live['payload']['SecurityAttributes'].append(live['payload']['SecurityAttributes'][0])
    report = read(admin)
    assert report['review'] is None and report['comparison']['status'] == 'not_comparable'


def test_recorded_drift_survives_reset_without_changing_baseline(admin, live, monkeypatch):
    from app import firmware_security_review as review
    monkeypatch.setattr(review, 'HISTORY_LIMIT', 2)
    url = URL + '/comparisons'
    first = approval(read(admin))
    assert admin.post(url, json=first).status_code == 409
    assert admin.put(URL + '/baseline', json=first).status_code == 200
    report = read(admin)
    assert report['history'] == []
    assert admin.post(url, json=approval(report)).status_code == 200
    assert admin.post(url, json=approval(report)).status_code == 409
    assert admin.put(URL + '/baseline', json=approval(report)).status_code == 409
    live['payload']['SecurityAttributes'][0].update(Flags=[], HsiResult='not-enabled')
    assert admin.post(url, json=approval(read(admin))).json() == {'recorded': True, 'authorizes_change': False}
    recorded = read(admin)
    assert recorded['baseline'] == report['baseline']
    assert recorded['comparison']['status'] == 'drifted'
    current, prior = recorded['history']
    assert prior['status'] == 'unchanged' and current['current_baseline']
    assert current['counts']['regressed'] == 1
    assert current['changes'][0]['before'] == 'passed' and current['changes'][0]['after'] == 'failed'
    assert admin.put(URL + '/baseline', json=approval(recorded)).status_code == 200
    changed = read(admin)
    assert changed['comparison']['status'] == 'unchanged'
    reset, saved = changed['history']
    assert reset['action'] == 'replacement' and saved['id'] == current['id']
    assert not reset['current_baseline'] and not saved['current_baseline']
    with Session() as session:
        assert session.query(Audit).filter_by(action='firmware.hsi_baseline.compare').count() == 2
        session.get(Host, 'fw-host').lifecycle_revision = 'replacement'
        session.commit()
    assert read(admin)['history'] == []


def test_comparison_summary_limits_changes_and_prioritizes_regressions(admin, live):
    assert admin.put(URL + '/baseline', json=approval(read(admin))).status_code == 200
    attrs = live['payload']['SecurityAttributes']
    attrs[0].update(Flags=[], HsiResult='not-enabled')
    attrs.extend(dict(attrs[0], AppstreamId=f'org.fwupd.hsi.A{n}') for n in range(24))
    assert admin.post(URL + '/comparisons', json=approval(read(admin))).status_code == 200
    entry, = read(admin)['history']
    assert entry['total_changes'] == 25 and len(entry['changes']) == 20
    assert entry['changes'][0]['kind'] == 'regressed'


def test_exception_review_lifecycle(admin, live, monkeypatch):
    from app import main
    url = URL + '/exceptions'
    assert admin.put(URL + '/baseline', json=approval(read(admin))).status_code == 200
    item = live['payload']['SecurityAttributes'][0]
    name = item['AppstreamId']
    request = dict(attribute=name, action='request', days=2)
    assert admin.post(url, json={**approval(read(admin)), **request}).status_code == 409
    item.update(Flags=[], HsiResult='not-enabled')
    data = {**approval(read(admin)), **request}
    assert admin.post(url, json=dict(data, days=181)).status_code == 422
    assert admin.post(url, json=data).json() == {'saved': True, 'authorizes_change': False}
    assert admin.post(url, json=data).status_code == 409
    pending = read(admin)
    assert pending['exceptions'][0]['state'] == 'pending'
    approve = dict(**approval(pending), attribute=name, action='approve')
    assert admin.post(url, json=approve).status_code == 422
    monkeypatch.setitem(main.app.dependency_overrides, main.admin_user, lambda: {'username': 'reviewer'})
    previous = item.copy()
    item['Version'] = '3.2'
    assert admin.post(url, json=approve).status_code == 409
    assert read(admin)['exceptions'][0]['state'] == 'reassess'
    assert admin.post(url, json={**approve, **approval(read(admin))}).status_code == 409
    item.clear()
    item.update(previous)
    assert admin.post(url, json={**approve, **approval(read(admin))}).status_code == 200
    approved = read(admin)
    exception = approved['exceptions'][0]
    assert exception['state'] == 'excepted' and exception['reviewer'] == 'reviewer'
    assert approved['comparison']['counts']['regressed'] == 1
    assert approved['comparison']['requires_review']
    item['Version'] = '4.2'
    assert read(admin)['exceptions'][0]['state'] == 'reassess'
    with Session() as session:
        from app.firmware_security_review import _disposition
        entry = session.get(Setting, 'firmware-hsi:fw-host').value['exceptions'][0]
        assert _disposition(entry, approved, exception['expires_at']) == 'expired'
    remove = dict(**approval(read(admin)), attribute=name, action='remove')
    assert admin.post(url, json=remove).status_code == 200
    assert read(admin)['exceptions'] == []
    assert admin.post(url, json=remove).status_code == 409
