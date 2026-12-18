import time

import pytest

from app import firmware_compliance, firmware_evidence
from app.db import Host, Session
from tests.test_firmware_evidence import report
from tests.test_firmware_policy_store import save, seed
from tests.test_route_roles import session_for

URL = '/api/firmware/compliance/fleet'


def test_report_uses_one_snapshot_across_pages(admin, monkeypatch):
    seed(*(f'server-{i:02d}' for i in range(42)))
    assert save(admin, [{'scope': 'fleet', 'policy': {'min_version': '2.0'}}]).status_code == 200
    with Session() as session:
        session.get(Host, 'server-41').enabled = False
        for key in ('server-00', 'server-20', 'server-40'):
            sample = report('private-id')
            sample['observed_at'] = time.time()
            sample['classification']['status'] = 'update_available'
            sample['classification']['devices'][0].update(version='1.0', flags=[], status='update_available')
            firmware_evidence.record(session, session.get(Host, key), sample, time.time())
        session.commit()
    original = firmware_evidence.compliance_page
    observations = []

    def observe(session, offset, limit, *, evaluated_at):
        connection = session.connection()
        if connection.dialect.name == 'sqlite':
            assert connection.connection.driver_connection.in_transaction
        else:
            assert connection.get_isolation_level() == 'REPEATABLE READ'
        observations.append((offset, evaluated_at))
        return original(session, offset, limit, evaluated_at=evaluated_at)

    monkeypatch.setattr(firmware_evidence, 'compliance_page', observe)
    response = admin.get(URL)
    assert response.status_code == 200, response.text
    result = response.json()
    assert observations == [(n, result['evaluated_at']) for n in (0, 20, 40)]
    assert result['coverage']['expected'] == len(result['items']) == 41
    assert result['coverage']['reported'] == 3
    assert result['host_counts']['stale_unknown'] == 38
    assert result['host_counts']['noncompliant'] == result['device_counts']['noncompliant'] == 3
    assert not result['authorizes_firmware_operation'] and not result['complete']
    assert 'private-id' not in response.text
    assert admin.get(URL).json()['fleet_revision'] == result['fleet_revision']
    with Session() as session:
        session.get(Host, 'server-40').lifecycle_revision = 'changed'
        session.commit()
    assert admin.get(URL).json()['fleet_revision'] != result['fleet_revision']


def test_empty_and_over_limit_never_silently_truncate(admin, monkeypatch):
    result = admin.get(URL).json()
    assert result['items'] == [] and result['coverage']['expected'] == 0
    monkeypatch.setattr(firmware_compliance, 'MAX_HOSTS', 2)
    seed('a', 'b')
    assert len(admin.get(URL).json()['items']) == 2
    seed('c')
    response = admin.get(URL)
    assert response.status_code == 422 and 'items' not in response.json()


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_fleet_export_is_admin_only(admin, role):
    assert session_for(admin, role).get(URL).status_code == 403
