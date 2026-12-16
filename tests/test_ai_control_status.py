from decimal import Decimal
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import event

from app import ai, ai_admission, ai_budget, ai_control_status, ai_policy, ai_pricing, ai_provider_backoff, ai_runs
from app.db import Session, Setting
from app.security import seal


def configure(*, enabled=True, model='fixture-model', mode='unthrottled', rate=20, cap=10):
    with Session() as session:
        session.merge(Setting(key='config', value={
            'ai_enabled': enabled,
            'ai_model': model,
            'ai_control_mode': mode,
            'ai_rate_per_hour': rate,
            'ai_daily_cap_usd': cap,
            'ai_budget_timezone': 'UTC',
        }))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture')}))
        session.commit()


def priced_catalog(monkeypatch):
    # These cases exercise other gates; keep the #735 pricing gate open for them.
    monkeypatch.setattr(ai_pricing, 'VERIFIED_AT', 0)
    monkeypatch.setattr(ai_pricing, 'EXPIRES_AT', 4_000_000_000)


@pytest.mark.parametrize('endpoint', [
    '/api/investigation-status',
    '/api/settings/ai-control-status',
    '/api/settings',
])
def test_ai_status_uses_one_saved_configuration_read(admin, endpoint):
    configure(model='gpt-6-luna', mode='rate_and_daily')
    config_reads = []

    def capture(_connection, _cursor, statement, _parameters, context, _many):
        if 'FROM settings' in statement and any(
                tuple(bound.values()) == ('config',) for bound in context.compiled_parameters):
            config_reads.append(statement)

    with Session() as session:
        engine = session.get_bind()
    event.listen(engine, 'before_cursor_execute', capture)
    try:
        response = admin.get(endpoint)
    finally:
        event.remove(engine, 'before_cursor_execute', capture)

    assert response.status_code == 200
    assert len(config_reads) == 1


def test_snapshot_uses_latest_simultaneous_gate_without_exposing_records(admin, monkeypatch):
    priced_catalog(monkeypatch)
    now = 2_000_000_000.0
    budget_reset = ai_budget._window(now, 'UTC')[1]
    configure(model='gpt-6-luna', mode='rate_and_daily', cap=0.01)
    with Session() as session:
        session.add_all([
            ai_admission.Admission(id='global', next_at=now + 60, admitted=7, updated=now, model='private-model'),
            ai_provider_backoff.ProviderBackoff(id='global', blocked_until=now + 120, failures=2,
                updated=now, reason='private provider detail'),
            ai_budget.BudgetEntry(id='private-call-id', run_id='private-run-id', call_id='private-receipt-id',
                created=now - 10, updated=now - 5, reset_at=budget_reset, timezone='UTC', model='private-model',
                status='reserved', reservation_usd=Decimal('0.01'), pricing_version='private-version',
                pricing_source='https://private.example.test'),
        ])
        session.commit()
        result = ai_control_status.snapshot(session, now)

    assert not result['can_start_now']
    assert result['next_start_at'] == budget_reset
    assert [(item['code'], item['next_at']) for item in result['blockers']] == [
        ('provider_backoff', now + 120),
        ('rate_throttle', now + 60),
        ('daily_cap', budget_reset),
    ]
    rendered = str(result)
    for private in ('private-call-id', 'private-run-id', 'private-receipt-id', 'private-model',
                    'private-version', 'private.example.test', 'private provider detail'):
        assert private not in rendered
    assert result['blockers'][0]['message'] == 'Shared provider backoff is waiting after a transient failure.'


@pytest.mark.parametrize('retry_after, delay, message', [
    (0, 60, 'Transient provider or transport failure; bounded exponential backoff is active.'),
    (120, 120, 'Provider Retry-After floor is active.'),
    (86401, 86400, 'Provider Retry-After exceeds 24 hours and was capped; an administrator may clear it after review.'),
])
def test_gate_explains_active_provider_wait(admin, monkeypatch, retry_after, delay, message):
    configure()
    now = 2_000_000_000.0
    monkeypatch.setattr(ai_control_status, 'time', SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(ai_provider_backoff.random, 'uniform', lambda low, high: high)
    ai_provider_backoff.failed(ai.AIError('private provider response', transient=True, retry_after=retry_after), now=now)

    response = admin.get('/api/settings/ai-control-status')
    assert response.status_code == 200
    result = response.json()
    assert not result['can_start_now']
    assert result['next_start_at'] == now + delay
    assert result['blockers'] == [
        {'code': 'provider_backoff', 'message': message, 'next_at': now + delay, 'recheck_at': None},
    ]
    assert 'private provider response' not in response.text

    now += delay
    expired = admin.get('/api/settings/ai-control-status').json()
    assert expired['can_start_now'] and not expired['blockers']


@pytest.mark.parametrize('enabled', [True, False])
def test_workspace_pause_reports_resume_guidance_and_preserves_saved_enablement(admin, enabled):
    configure(enabled=enabled)
    pause_route = '/api/settings/ai-pause'
    gates_route = '/api/settings/ai-control-status'
    with Session() as session:
        session.add(ai_provider_backoff.ProviderBackoff(
            id='global', blocked_until=4_000_000_000, failures=1,
            reason=ai_provider_backoff.RETRY_AFTER_REASON))
        session.commit()

    paused = admin.put(pause_route, json={'paused': True, 'expected_revision': ''})
    assert paused.status_code == 200
    gated = admin.get(gates_route).json()
    assert not gated['can_start_now']
    assert gated['next_start_at'] is None
    assert [item['code'] for item in gated['blockers']] == ['paused', 'provider_backoff']
    assert gated['blockers'][0] == {
        'code': 'paused', 'message': ai_policy.GLOBAL_PAUSE_MESSAGE,
        'next_at': None, 'recheck_at': None,
    }
    worker = admin.get('/api/investigation-status').json()
    assert not worker['enabled']
    assert worker['workspace_paused'] is True
    assert worker['reason'] == 'paused'
    assert worker['message'] == ai_policy.GLOBAL_PAUSE_MESSAGE
    assert admin.get('/api/update-scores/status').json()['scheduler'] == 'ai_paused'
    with Session() as session:
        assert session.get(Setting, 'config').value['ai_enabled'] is enabled

    resumed = admin.put(pause_route, json={'paused': False, 'expected_revision': paused.json()['revision']})
    assert resumed.status_code == 200
    refreshed = admin.get(gates_route).json()
    expected = ['provider_backoff'] if enabled else ['disabled', 'provider_backoff']
    assert [item['code'] for item in refreshed['blockers']] == expected
    assert refreshed['next_start_at'] == (4_000_000_000 if enabled else None)
    worker = admin.get('/api/investigation-status').json()
    assert worker['enabled'] is enabled
    assert worker['workspace_paused'] is False
    assert (worker['reason'] == 'disabled') is not enabled
    expected_scheduler = 'enabled' if enabled else 'ai_disabled'
    assert admin.get('/api/update-scores/status').json()['scheduler'] == expected_scheduler


def test_indefinite_policy_or_configuration_blocker_refuses_a_claimed_time(admin):
    configure(enabled=False, model='', mode='rate')
    with Session() as session:
        session.delete(session.get(Setting, 'openai_key'))
        session.add(ai_admission.Admission(id='global', next_at=1300, admitted=1, updated=1000, model='m'))
        session.commit()
        result = ai_control_status.snapshot(session, 1000)
    assert not result['can_start_now'] and result['next_start_at'] is None
    assert [item['code'] for item in result['blockers']] == ['disabled', 'configuration', 'rate_throttle']


@pytest.mark.parametrize('overlapping', [True, False], ids=['retained-window', 'current-window'])
def test_exhausted_cap_distinguishes_recheck_from_retry(admin, monkeypatch, overlapping):
    priced_catalog(monkeypatch)
    now = datetime(2026, 3, 8, 8, 0, tzinfo=timezone.utc).timestamp()
    created = datetime(2026, 3, 7, 22, 0, tzinfo=timezone.utc).timestamp()
    timezone_name = 'Pacific/Kiritimati'
    reservation_zone = 'Pacific/Pago_Pago' if overlapping else timezone_name
    reservation_reset = ai_budget._window(created, reservation_zone)[1]
    configured_reset = ai_budget._window(now, timezone_name)[1]
    configure(model='gpt-6-luna', mode='daily_cap', cap=1)
    with Session() as session:
        settings = dict(session.get(Setting, 'config').value)
        settings['ai_budget_timezone'] = timezone_name
        session.merge(Setting(key='config', value=settings))
        session.merge(Setting(key='worker:heartbeat', value={'seen': now}))
        session.add(ai_budget.BudgetEntry(id='window', created=created, updated=created,
            reset_at=reservation_reset, timezone=reservation_zone, model='fixture-model', status='sent',
            reservation_usd=Decimal('1'), pricing_version='fixture', pricing_source='fixture'))
        session.commit()
        result = ai_control_status.snapshot(session, now)
        assert ai_budget.status(session, configured_reset)['remaining_usd'] == ('0' if overlapping else '1')
        assert ai_budget.status(session, reservation_reset)['remaining_usd'] == '1'

    blocker = result['blockers'][0]
    assert blocker['code'] == 'daily_cap'
    assert blocker['next_at'] == result['next_start_at'] == (None if overlapping else configured_reset)
    assert blocker['recheck_at'] == (configured_reset if overlapping else None)
    if overlapping:
        assert 'recheck boundary only' in blocker['message']

    monkeypatch.setattr(ai_runs, 'time', SimpleNamespace(time=lambda: now))
    response = admin.get('/api/investigation-status')
    assert response.status_code == 200
    status = response.json()
    assert status['reason'] == 'spend_limited'
    assert status['retry_at'] == result['next_start_at']
    assert status['budget']['remaining_usd'] == '0'
    assert status['budget']['next_reset'] == configured_reset
    assert status['budget']['next_reset_authoritative'] is (not overlapping)
    if overlapping:
        assert 'earlier budget windows can still count' in status['message']


def test_unthrottled_configured_snapshot_is_read_only_and_explains_remaining_gates(admin):
    configure()
    response = admin.get('/api/settings/ai-control-status')
    assert response.status_code == 200
    result = response.json()
    assert result['mode'] == 'unthrottled' and result['can_start_now']
    assert result['next_start_at'] is None and result['blockers'] == []
    assert 'call-specific conservative price quote' in result['limitations'][0]
    with Session() as session:
        assert session.get(ai_admission.Admission, 'global') is None
        assert session.get(ai_provider_backoff.ProviderBackoff, 'global') is None
        assert not list(session.query(ai_budget.BudgetEntry))


def test_old_settings_use_shared_gates_without_separate_allowances(admin):
    for mode in ('legacy', 'rate', 'daily_cap', 'rate_and_daily', 'unthrottled'):
        configure(mode=mode)
        with Session() as session:
            result = ai_control_status.snapshot(session, 1000)
            assert result['mode'] == ('rate' if mode == 'legacy' else mode)
            assert result['limitations'] == ai_control_status.LIMITATIONS
            assert result['purpose_limits'] == []


def test_control_snapshot_requires_admin(client):
    assert client.get('/api/settings/ai-control-status').status_code in (401, 403)
