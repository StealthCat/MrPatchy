import time

import pytest
from sqlalchemy import event

from app import ai_claims, ai_runs
from app.db import Session, Setting, engine


def claim(run_id, now, expires):
    return ai_claims.Claim(
        subject=run_id, host_id='fixture', token='fixture', worker_id='fixture',
        boot_id='fixture', run_id=run_id, revision='fixture', configuration='fixture',
        created=now - 60, renewed=now - 60, expires=expires,
    )


@pytest.mark.parametrize('state,expected_error', [
    ('error', 'Latest diagnostic'), ('interrupted', 'Latest diagnostic'), ('complete', ''),
])
def test_status_reads_running_stage_and_latest_diagnostic_together(admin, state, expected_error):
    now = time.time()
    with Session() as session:
        session.add_all([
            Setting(key='config', value={
                'ai_enabled': True, 'ai_model': 'fixture', 'ai_control_mode': 'legacy',
            }),
            Setting(key='openai_key', value={'encrypted': 'fixture'}),
            Setting(key='worker:heartbeat', value={'seen': now}),
            ai_runs.AIRun(id='running-old', purpose='triage', started=now - 40, stage='older stage'),
            ai_runs.AIRun(id='running-new', purpose='triage', started=now - 30, stage='evidence'),
            ai_runs.AIRun(id='expired', purpose='triage', started=now - 29, stage='stale stage'),
            ai_runs.AIRun(id='orphan', purpose='triage', started=now - 28, stage='unlinked stage'),
            ai_runs.AIRun(id='worker-new', purpose='worker', started=now - 20,
                         state=state, message='Latest diagnostic'),
            ai_runs.AIRun(id='unrelated', purpose='update_scoring', started=now - 10,
                         stage='unrelated stage', message='Unrelated diagnostic'),
            claim('running-old', now, now + 60),
            claim('running-new', now, now + 45),
            claim('expired', now, now - 1),
        ])
        session.commit()

    detail_reads = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        query = statement.lower()
        if 'from ai_runs' in query and ('ai_runs.stage' in query or 'ai_runs.message' in query):
            detail_reads.append(query)

    event.listen(engine, 'before_cursor_execute', capture)
    try:
        with Session() as session:
            status = ai_runs.status(session)
    finally:
        event.remove(engine, 'before_cursor_execute', capture)

    assert status['reason'] == 'running'
    assert status['message'].endswith('Latest stage: evidence')
    assert status['active'] == 2
    assert status['active_lease_expires_at'] == pytest.approx(now + 45)
    assert status['last_run'] == 'worker-new'
    assert status['last_error'] == expected_error
    assert len(detail_reads) == 1
    assert 'union all' in detail_reads[0]
    assert detail_reads[0].count('order by ai_runs.started desc') == 3
    assert detail_reads[0].count('ai_runs.purpose =') == 3
    assert 'min(ai_triage_claims.expires)' in detail_reads[0]
    assert 'ai_runs.subject' not in detail_reads[0]
    assert 'ai_runs.model' not in detail_reads[0]


@pytest.mark.parametrize('expires_in,expected_reason', [(-1, 'idle'), (60, 'running')])
def test_status_ignores_stale_run_stage_even_when_live_diagnostics_are_missing(admin, expires_in, expected_reason):
    now = time.time()
    with Session.begin() as session:
        session.add_all([
            Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture'}),
            Setting(key='openai_key', value={'encrypted': 'fixture'}),
            Setting(key='worker:heartbeat', value={'seen': now}),
            ai_runs.AIRun(id='stale', purpose='triage', stage='stale diagnostic'),
            claim('stale', now, now - 10),
            claim('no-run', now, now + expires_in),
        ])

    response = admin.get('/api/investigation-status')
    assert response.status_code == 200
    status = response.json()
    assert status['reason'] == expected_reason
    assert status['active'] == int(expires_in > 0)
    assert status['last_run'] == 'stale'
    assert 'stale diagnostic' not in status['message']
    assert 'Latest stage' not in status['message']
    with Session() as session:
        assert session.get(ai_runs.AIRun, 'stale').state == 'running'


def test_status_has_empty_run_details_when_no_matching_history(admin):
    with Session() as session:
        session.add(ai_runs.AIRun(id='unrelated', purpose='update_scoring', stage='unrelated'))
        session.commit()
        status = ai_runs.status(session)

    assert status['last_run'] is None
    assert status['last_error'] == ''


def test_latest_diagnostic_breaks_timestamp_ties_by_run_id(admin):
    with Session() as session:
        session.add_all([
            ai_runs.AIRun(id='first-triage', purpose='triage', started=123, state='complete'),
            ai_runs.AIRun(id='worker', purpose='worker', started=123, state='complete'),
            ai_runs.AIRun(id='z-last-triage', purpose='triage', started=123,
                         state='error', message='Latest diagnostic'),
            ai_runs.AIRun(id='newer-unrelated', purpose='update_scoring', started=124),
        ])
        session.commit()
        assert ai_runs._status_run_details(session, 124) == (None, 'z-last-triage', 'Latest diagnostic', 0, None)
