"""Explicitly activated per-feature model routing for process triage (#1939)."""

import pytest
from sqlalchemy import select

from app import ai, ai_assessments, ai_claims, ai_connection_inventory, ai_policy, ai_retry, ai_runs, worker
from app.db import Behavior, Session, Setting
from test_ai_assessments import provider, seed
from test_ai_live_routing import OVERRIDE, STAGE, activate, stage


def capture(monkeypatch, checks=None):
    """Record each provider request's model; the first answer may request follow-up evidence."""
    sent = []

    def post(*args, **kwargs):
        sent.append(kwargs['json']['model'])
        return provider('low', checks if checks and len(sent) == 1 else [])
    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(worker.ssh, 'call', lambda *a, **k: {'identity_verified': True, 'sha256': 'a' * 64})
    return sent


def pending():
    seed(verdict='pending')


def activate_override(admin, model=OVERRIDE):
    staged = stage(admin, {'triage_first': model})
    activated = activate(admin, ['triage_first'], staged)
    assert activated.status_code == 200, activated.text
    return activated


def outcome():
    with Session() as s:
        row = s.get(Behavior, 'subject')
        runs = [run.model for run in s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'triage'))]
        models = [record.model for record in s.scalars(select(ai_assessments.Assessment))]
        return row.verdict, runs, models


def features(admin):
    return {row['id']: row for row in admin.get(STAGE).json()['features']}


def test_no_active_override_sends_the_default_model_unchanged(admin, monkeypatch):
    pending()
    stage(admin, {'triage_first': OVERRIDE})  # Staged only: never live.
    sent = capture(monkeypatch, ['executable'])
    worker.investigate_one()
    assert sent == ['fixture-model', 'fixture-model']
    assert outcome() == ('low', ['fixture-model'], ['fixture-model'])
    triage = features(admin)['triage_first']
    assert triage['live_routing'] is True and (triage['model'], triage['model_source']) == ('fixture-model', 'default')


@pytest.mark.parametrize('checks', [None, ['executable']])
def test_first_override_leaves_followup_on_default(admin, monkeypatch, checks):
    pending()
    activate_override(admin)
    sent = capture(monkeypatch, checks)
    worker.investigate_one()
    assert sent == ([OVERRIDE, 'fixture-model'] if checks else [OVERRIDE])
    assert outcome() == ('low', [OVERRIDE], [OVERRIDE])
    listed = features(admin)
    assert (listed['triage_first']['model'], listed['triage_first']['model_source']) == (OVERRIDE, 'feature')
    followup = listed['triage_followup']
    assert followup['live_routing'] is True and 'follows' not in followup
    assert (followup['model'], followup['model_source']) == ('fixture-model', 'default')


def test_retry_signature_binds_the_routed_model(admin, monkeypatch):
    pending()
    with Session() as s:
        default = ai_retry.configuration(s)
    activate_override(admin)
    with Session() as s:
        routed = ai_retry.configuration(s)
        key = s.get(Setting, 'openai_key').value
    assert routed != default
    assert routed == ai_retry.configuration_signature(OVERRIDE, key, 'fixture-model')
    capture(monkeypatch)
    worker.investigate_one()
    with Session() as s:
        assert s.get(ai_retry.TriageRetry, 'subject') is None or \
            s.get(ai_retry.TriageRetry, 'subject').configuration == routed


def test_unpriced_override_admits_nothing_and_sends_nothing(admin, monkeypatch):
    pending()
    with Session() as s:
        s.merge(Setting(key=ai_connection_inventory.ACTIVE_ROUTES_KEY,
                        value={'revision': 1, 'overrides': {'triage_first': 'unpriced-fixture-model'}}))
        s.commit()
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('No provider call for this route'))
    assert ai_claims.acquire() is None
    worker.investigate_one()
    assert outcome() == ('pending', [], [])
    with Session() as s:
        assert s.scalar(select(ai_claims.Claim)) is None


@pytest.mark.parametrize('change', ['activate', 'deactivate', 'default'])
def test_route_change_after_claim_sends_nothing_stale(admin, monkeypatch, change):
    # 'default' runs with no override, where the default model is the route.
    pending()
    if change == 'deactivate':
        activate_override(admin)
    refused = []

    def post(*args, **kwargs):
        refused.append(kwargs['json']['model'])
        return provider('low')
    monkeypatch.setattr(ai.transport, 'post', post)
    require = ai_policy.require

    def changed(host_ids):
        # Runs after the claim, at the provider boundary, before the lease recheck.
        with Session() as s:
            if change == 'default':
                cfg = s.get(Setting, 'config')
                cfg.value = {**cfg.value, 'ai_model': 'changed-model'}
            else:
                active = s.get(Setting, ai_connection_inventory.ACTIVE_ROUTES_KEY)
                overrides = {} if change == 'deactivate' else {'triage_first': OVERRIDE}
                s.merge(Setting(key=ai_connection_inventory.ACTIVE_ROUTES_KEY,
                                value={'revision': (active.value['revision'] if active else 0) + 1,
                                       'overrides': overrides}))
            s.commit()
        return require(host_ids)
    monkeypatch.setattr(ai_policy, 'require', changed)
    worker.investigate_one()
    assert refused == []
    verdict, runs, models = outcome()
    assert verdict == 'pending' and models == []


def test_default_model_change_does_not_move_two_overridden_stages(admin, monkeypatch):
    pending()
    routes = {'triage_first': OVERRIDE, 'triage_followup': 'gpt-4o-mini'}
    staged = stage(admin, routes)
    assert activate(admin, list(routes), staged).status_code == 200
    with Session() as s:
        before = ai_retry.configuration(s)
        cfg = s.get(Setting, 'config')
        cfg.value = {**cfg.value, 'ai_model': 'changed-model'}
        s.commit()
        assert ai_retry.configuration(s) == before
    sent = capture(monkeypatch)
    worker.investigate_one()
    assert sent == [OVERRIDE]


def test_activation_of_another_feature_keeps_the_triage_route(admin, monkeypatch):
    pending()
    staged = stage(admin, {'triage_first': OVERRIDE, 'startup_plan': OVERRIDE})
    assert activate(admin, ['triage_first'], staged).status_code == 200
    with Session() as s:
        before = ai_retry.configuration(s)
    assert activate(admin, ['triage_first', 'startup_plan'], staged, revision=1).status_code == 200
    with Session() as s:
        assert ai_retry.configuration(s) == before
    sent = capture(monkeypatch)
    worker.investigate_one()
    assert sent == [OVERRIDE]


def test_followup_override_binds_dispatch_budget_and_assessment(admin, monkeypatch):
    from app import ai_budget
    pending()
    staged = stage(admin, {'triage_followup': OVERRIDE})
    assert activate(admin, ['triage_followup'], staged).status_code == 200
    sent = capture(monkeypatch, ['executable'])
    quotes = []
    reserve = ai_budget.reserve

    def quote(payload):
        quotes.append(payload['model'])
        return reserve(payload)

    monkeypatch.setattr(ai_budget, 'reserve', quote)
    worker.investigate_one()
    assert quotes == sent == ['fixture-model', OVERRIDE]
    assert outcome() == ('low', ['fixture-model'], ['fixture-model'])
    with Session() as s:
        record = s.scalar(select(ai_assessments.Assessment))
        assert [item['model'] for item in record.inputs] == sent
        assert record.policy_hash == ai_assessments.digest([item['policy'] for item in record.inputs])
        assert record.policy_hash not in ai_assessments.triage_policy('fixture-model', 'fixture-model')[1]
        assert record.policy_hash in ai_assessments.triage_policy('fixture-model', OVERRIDE)[1]
    follow = features(admin)['triage_followup']
    assert (follow['model'], follow['model_source']) == (OVERRIDE, 'feature')


def test_route_drift_after_first_request_blocks_followup(admin, monkeypatch):
    pending()
    sent = []

    def post(*args, **kwargs):
        sent.append(kwargs['json']['model'])
        with Session.begin() as session:
            session.merge(Setting(key=ai_connection_inventory.ACTIVE_ROUTES_KEY,
                                  value={'revision': 1, 'overrides': {'triage_followup': OVERRIDE}}))
        return provider('low', ['executable'])

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(worker.ssh, 'call', lambda *a, **k: {'identity_verified': True})
    worker.investigate_one()
    assert sent == ['fixture-model']
    assert outcome() == ('pending', ['fixture-model'], [])


def test_unpriced_followup_prevents_even_first_request(admin, monkeypatch):
    pending()
    with Session.begin() as session:
        session.merge(Setting(key=ai_connection_inventory.ACTIVE_ROUTES_KEY,
                              value={'revision': 1, 'overrides': {'triage_followup': 'unpriced-fixture-model'}}))
    sent = capture(monkeypatch)
    worker.investigate_one()
    assert sent == [] and outcome() == ('pending', [], [])
