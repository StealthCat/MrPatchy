import pytest

from app.db import Host, Session, Setting
from tests.test_service_tokens import PATH, bearer, issue, rotate


def seed():
    with Session() as session:
        for i in ['one', 'two', 'disabled', 'deleted']:
            session.add(Host(id=i, name=i, address='192.0.2.1', fingerprint='fixture',
                             enabled=i!='disabled', deleted_at=1 if i=='deleted' else 0))
        session.commit()


def test_scope_enforces_all_reads_and_rotation(admin):
    seed()
    first = issue(admin, host_ids=['one'])
    second = rotate(admin, first['id'])
    assert second['scope']['host_ids'] == first['scope']['host_ids'] == ['one']
    assert all(r['scope']['host_ids'] == ['one'] for r in admin.get(PATH).json())
    assert admin.get('/api/hosts', headers=bearer(first['token'])).status_code == 401
    headers = bearer(second['token'])
    assert [h['id'] for h in admin.get('/api/hosts', headers=headers).json()] == ['one']
    for route in ('packages', 'spool-health'):
        for host in ['one', 'two', 'absent', 'disabled', 'deleted']:
            response = admin.get(f'/api/hosts/{host}/{route}', headers=headers)
            assert response.status_code == (200 if host=='one' else 403)
    assert admin.post('/api/hosts/one/patch', headers=headers, json={}).status_code == 403
    with Session() as session:
        session.get(Host, 'one').enabled = False
        session.commit()
    assert admin.get('/api/hosts', headers=headers).json() == []
    assert admin.get('/api/hosts/one/packages', headers=headers).status_code == 403


@pytest.mark.parametrize('bad', [None, ['two'], [], ['one', 'two'], {}])
def test_corrupt_or_lost_scope_never_grants_access_or_rotation(admin, bad):
    seed()
    issued = issue(admin, host_ids=['one'])
    with Session() as session:
        row = session.get(Setting, 'service-hosts:'+issued['id'])
        if bad is None:
            session.delete(row)
        else:
            row.value = {'host_ids': bad}
        session.commit()
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 403
    rotate(admin, issued['id'], expect=409)
    assert admin.get(PATH).json()[0]['scope']['host_ids'] == []


def test_invalid_selection_never_creates_token(admin):
    seed()
    for ids in [None, [], ['one']*101, ['one','one'], ['disabled'], ['deleted'], ['unknown'], ['two', 'absent']]:
        assert admin.post(PATH, json={'name':'test', 'expires_in_seconds':600,'host_ids':ids}).status_code in (400,422)
    assert admin.get(PATH).json() == []
