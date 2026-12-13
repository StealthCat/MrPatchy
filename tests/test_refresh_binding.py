import pytest

from app import worker
from app.asset_group_store import KEY
from app.db import Audit, Host, Job, Session, Setting
from tests.test_asset_group_preview import WEB
from tests.test_asset_group_store import DRAFT, URL
from tests.test_service_group_scope import groups
from tests.test_service_tokens import bearer, issue


@pytest.mark.parametrize('change', ['definition', 'asset', 'trust', 'legacy', 'invalid', 'unchanged'])
def test_refresh_binding(admin, monkeypatch, change):
    groups(admin)
    with Session() as session:
        session.get(Host, 'h-web').fingerprint = 'fixture'
        session.commit()
    token = issue(admin, host_ids=['h-web'], group_id='prod', allow_refresh=True)
    headers = bearer(token['token']) | {'Idempotency-Key': 'frozen-refresh'}
    job_id = admin.post('/api/hosts/h-web/actions/refresh', headers=headers).json()['job_id']
    with Session() as session:
        job = session.get(Job, job_id)
        assert len(job.payload['_asset_binding']) == 64
        assert 'fixture' not in str(job.payload)
        if change == 'trust':
            session.get(Host, 'h-web').fingerprint = 'changed'
        if change == 'legacy':
            job.payload = {k: v for k, v in job.payload.items() if k != '_asset_binding'}
        if change == 'invalid':
            session.get(Setting, KEY).value = {}
        session.commit()
    if change == 'definition':
        draft = dict(DRAFT, expected_revision=admin.get(URL).json()['revision'])
        review = admin.post(URL+'/review', json=draft).json()['review']
        assert admin.put(URL, json=dict(draft, review=review)).status_code == 200
    if change == 'asset':
        body = {'asset': dict(WEB, owner='different'), 'expected_revision': ''}
        assert admin.put('/api/hosts/h-web/asset', json=body).status_code == 200
    calls = []
    monkeypatch.setattr(worker, 'update_repos', lambda s, h: calls.append(h.id) or 'ok')
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        if change == 'unchanged':
            assert job.state == 'complete' and calls == ['h-web']
        else:
            assert job.state == 'cancelled' and not calls
            assert job.output in session.query(Audit).filter_by(action='service refresh cancelled').one().detail
