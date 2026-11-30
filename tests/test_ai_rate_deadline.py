"""Timed scoring and plan waits preserve the shared start instant."""
from decimal import Decimal

from sqlalchemy import select

from app import ai, ai_admission, ai_budget, ai_runs, incidents, update_scores, worker
from app.db import Job, Session, Setting
from tests.test_ai_daily_cap_billable_paths import (
    NOW,
    clock as clock,
    configure,
    ledger_rows,
    plan_body,
    refuse_transport,
    respond,
    scores,
    seed_scoring,
    seed_security_plan,
)

START_AT = NOW + 30


def seed_rate(mode):
    configure(Decimal('1'))
    with Session.begin() as session:
        config = session.get(Setting, 'config')
        config.value = {**config.value, 'ai_control_mode': mode, 'ai_rate_per_hour': 120}
        session.add(ai_admission.Admission(id='global', next_at=START_AT, admitted=1,
                                           updated=NOW, model='fixture-model'))


def delay_rate_refusal(monkeypatch, clock, recorded_at):
    admit = ai_admission.admit

    def delayed(model):
        try:
            return admit(model)
        except ai.AIError as error:
            assert error.policy_wait and error.retry_after == 3
            clock.value = recorded_at
            raise

    monkeypatch.setattr(ai_admission, 'admit', delayed)


def test_scoring_retains_the_rate_start_and_rechecks_an_extension(admin, clock, monkeypatch):
    seed_rate('rate')
    seed_scoring()
    refuse_transport(monkeypatch)
    clock.value = START_AT - 3
    with monkeypatch.context() as delayed:
        delay_rate_refusal(delayed, clock, START_AT - 1)
        update_scores.run_one()

    with Session.begin() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'deferred' and score.next_at == START_AT
        run = session.get(ai_runs.AIRun, score.run_id)
        assert run.state == 'deferred' and run.calls == 0
        gate = session.get(ai_admission.Admission, 'global')
        assert gate.admitted == 1
        gate.next_at = START_AT + 15
    assert ledger_rows() == []

    clock.value = START_AT
    update_scores.run_one()
    with Session() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'deferred' and score.next_at == START_AT + 15
        assert session.get(ai_runs.AIRun, score.run_id).calls == 0
        assert session.get(ai_admission.Admission, 'global').admitted == 1
    assert ledger_rows() == []

    clock.value = START_AT + 15
    monkeypatch.setattr(ai.transport, 'post', respond(scores))
    update_scores.run_one()
    with Session() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'complete' and score.score == 40 and score.next_at == 0
        assert session.get(ai_runs.AIRun, score.run_id).calls == 1
        assert session.get(ai_admission.Admission, 'global').admitted == 2
    assert ledger_rows() == []  # Rate-only work does not use the daily-cap ledger.


def test_capped_plan_resumes_after_delayed_rate_refusal_without_counting_spend(admin, clock, monkeypatch):
    seed_rate('rate_and_daily')
    job_id, incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    clock.value = START_AT - 3
    with monkeypatch.context() as delayed:
        delay_rate_refusal(delayed, clock, START_AT + 1)
        worker.execute(job_id)

    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == START_AT and job.payload['_ai_deferred']
        assert session.scalar(select(incidents.Plan)) is None
        refused = session.scalar(select(ai_runs.AIRun))
        assert refused.state == 'deferred' and refused.calls == 0
        assert Decimal(ai_budget.status(session)['counted_usd']) == 0
        assert session.get(ai_admission.Admission, 'global').admitted == 1
    [unsent] = ledger_rows()
    assert unsent.status == 'released' and not unsent.call_id

    monkeypatch.setattr(ai.transport, 'post', respond(plan_body(incident_id)))
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'complete' and job.next_at == 0 and '_ai_deferred' not in job.payload
        assert session.scalar(select(incidents.Plan)).incident_id == incident_id
        assert session.get(ai_admission.Admission, 'global').admitted == 2
    by_state = {entry.status: entry for entry in ledger_rows()}
    assert set(by_state) == {'released', 'settled'}
    assert by_state['released'].id == unsent.id and by_state['settled'].call_id
