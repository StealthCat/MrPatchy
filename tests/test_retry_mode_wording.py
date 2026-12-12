"""Investigation and update-score retry name only the usage controls of the saved AI mode (#2787).

Hourly limits exist only in legacy mode; every other mode must not advertise them,
matching ``aiAdmissionControl`` in ``app/static/fleet.js``.
"""
import pytest
from sqlalchemy import select

from app import ai_retry_wording, scoring_block_notifications
from app import triage_block_notifications as blocked
from app.db import Behavior, Session
from test_triage_block_notifications import block_all, seed, set_config

MODES = {
    'legacy': 'legacy hourly limits',
    'rate': 'the shared rate throttle',
    'daily_cap': 'the daily spend cap',
    'rate_and_daily': 'the shared rate throttle and daily spend cap',
}
ALWAYS = ('AI pause', 'data sharing', 'provider limits')


@pytest.mark.parametrize('mode', [*MODES, 'unthrottled'])
def test_wording_names_only_the_saved_mode_controls(mode):
    text = blocked.retry_analysis(mode)
    assert text.startswith('Retry requested by an administrator. ')
    assert all(gate in text for gate in ALWAYS)
    assert ('hourly' in text) == (mode == 'legacy')
    assert ('rate throttle' in text) == (mode in ('rate', 'rate_and_daily'))
    assert ('daily spend cap' in text) == (mode in ('daily_cap', 'rate_and_daily'))
    if mode == 'unthrottled':
        assert 'rate and spend limits are off (Unthrottled)' in text
    else:
        assert MODES[mode] + ' still apply.' in text


def test_unknown_mode_falls_back_without_claiming_a_specific_limit():
    text = ai_retry_wording.still_applies('future-mode')
    assert 'the configured AI usage limits' in text and 'hourly' not in text


def analyses():
    with Session() as s:
        return {row.host_id: row.analysis for row in s.scalars(select(Behavior))}


@pytest.mark.parametrize('mode', [*MODES, 'unthrottled'])
def test_single_retry_stores_and_reports_mode_wording(admin, monkeypatch, mode):
    seed(('one',))
    block_all(monkeypatch)
    set_config(ai_control_mode=mode)
    reply = admin.post('/api/investigations/subject-one/retry')
    assert reply.status_code == 200, reply.text
    detail = reply.json()['detail']
    assert detail.endswith(ai_retry_wording.still_applies(mode))
    assert ('hourly' in detail) == (mode == 'legacy')
    assert analyses() == {'one': blocked.retry_analysis(mode)}


@pytest.mark.parametrize('route', ['/api/investigations/blocked/retry', '/api/hosts/one/investigations/blocked/retry'])
@pytest.mark.parametrize('mode', ['daily_cap', 'unthrottled', 'legacy'])
def test_blocked_retry_stores_and_reports_mode_wording(admin, monkeypatch, mode, route):
    seed(('one',))
    block_all(monkeypatch)
    set_config(ai_control_mode=mode)
    reply = admin.post(route)
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert body['retried'] == 1
    assert body['detail'] == '1 blocked investigation queued. ' + ai_retry_wording.still_applies(mode)
    # daily_cap has no rate throttle; unthrottled has neither; only legacy has hourly limits.
    assert ('shared rate' in body['detail']) is False
    assert ('hourly' in body['detail']) == (mode == 'legacy')
    assert analyses() == {'one': blocked.retry_analysis(mode)}


@pytest.mark.parametrize('mode', ['legacy', 'daily_cap', 'unthrottled'])
def test_blocked_score_retry_stores_and_reports_mode_wording(admin, monkeypatch, mode):
    from app import ai, update_scores
    from app.update_scores import UpdateScore
    from test_scoring_block_notifications import rejected_key, seed as seed_scores, states
    seed_scores(('one',))
    rejected_key.calls = 0
    monkeypatch.setattr(ai.transport, 'post', rejected_key)
    update_scores.run_one()
    assert states() == {'one': 'blocked'}
    set_config(ai_control_mode=mode)
    body = admin.post('/api/update-scores/blocked/retry').json()
    expected = ai_retry_wording.still_applies(mode, data_sharing=False)
    assert body['retried'] == 1 and body['detail'].endswith(expected)
    # The evidence data-sharing setting does not gate update scoring, so it is not named.
    assert 'data sharing' not in body['detail'] and ('hourly' in body['detail']) == (mode == 'legacy')
    with Session() as s:
        assert [r.explanation for r in s.scalars(select(UpdateScore))] == [
            scoring_block_notifications.retry_explanation(mode)]
