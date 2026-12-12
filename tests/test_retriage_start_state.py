"""Re-triage confirmations say whether queued work can start now (#2785).

Queuing never depends on this report: it is read after commit and describes the
same shared start gates as the Investigations page plus per-server pause.
"""
import time
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_assessments, ai_budget, ai_control_status, retriage_start
from app.db import Session, Setting
from tests.test_ai_assessments import bulk, queue, seed, seed_many, selection

BASE = 'Fresh triage queued. Prior assessment retained; AI pause, model settings and admission limits still apply.'


@pytest.fixture(autouse=True)
def no_provider(monkeypatch):
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('Queueing must not call AI'))


def configure(**changes):
    with Session() as s:
        row = s.get(Setting, 'config')
        s.merge(Setting(key='config', value={**row.value, **changes}))
        s.commit()


def pause(*host_ids):
    with Session() as s:
        for host_id in host_ids:
            s.merge(Setting(key='server-ai:' + host_id, value={'paused': True}))
        s.commit()


def refreshes():
    with Session() as s:
        return sorted(row.subject for row in s.scalars(select(ai_assessments.Refresh)))


def test_no_gate_keeps_the_existing_detail_and_reports_can_start(admin):
    seed()
    response = queue(admin)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['detail'] == BASE
    start = body['ai_start']
    assert start['can_start_now'] is True and start['blockers'] == []
    assert start['paused_servers'] == 0 and start['servers'] == 1


def test_workspace_pause_is_named_and_the_request_stays_queued(admin):
    seed()
    configure(ai_integration_paused=True)
    response = queue(admin)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['detail'].startswith(BASE + ' Provider calls cannot start now: ')
    assert [item['code'] for item in body['ai_start']['blockers']] == ['paused']
    assert body['ai_start']['can_start_now'] is False
    assert refreshes() == ['subject']


def test_exhausted_daily_cap_reports_the_reset(admin, monkeypatch):
    seed()
    reset = time.time() + 3600
    status = {'enabled': True, 'remaining_usd': Decimal(0), 'next_reset': reset,
              'next_reset_authoritative': True}
    monkeypatch.setattr(ai_budget, 'status', lambda *a, **k: status)
    monkeypatch.setattr(ai_control_status.ai_pricing, 'model_status', lambda *a, **k: {'ok': True})
    monkeypatch.setattr(ai_control_status.budget_headroom_notifications, 'cap_below_minimum', lambda *a, **k: None)
    response = queue(admin)
    assert response.status_code == 200, response.text
    body = response.json()
    daily = [item for item in body['ai_start']['blockers'] if item['code'] == 'daily_cap']
    assert daily and daily[0]['next_at'] == reset
    assert 'no remaining recorded headroom' in body['detail']
    assert body['ai_start']['next_start_at'] == reset


def test_bulk_counts_only_selected_servers_with_ai_paused(admin):
    seed_many()
    pause('two', 'unrelated')
    response = bulk(admin, selection(admin))
    assert response.status_code == 200, response.text
    body = response.json()
    start = body['ai_start']
    assert start['paused_servers'] == 1 and start['servers'] == 2
    assert start['can_start_now'] is False and start['blockers'] == []
    assert 'AI is paused on 1 of the 2 selected server(s)' in body['detail']
    assert 'Provider calls cannot start now' not in body['detail']
    assert refreshes() == ['subject-0', 'subject-1', 'subject-2']


def test_unreadable_start_state_never_undoes_the_committed_queue(admin, monkeypatch):
    seed()

    def broken(session, now=None):
        raise RuntimeError('fixture failure')

    monkeypatch.setattr(ai_control_status, 'snapshot', broken)
    response = queue(admin)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['ai_start'] is None
    assert body['detail'] == BASE + ' ' + retriage_start.UNREADABLE
    assert refreshes() == ['subject']


def test_explain_joins_each_blocker_as_its_own_sentence():
    start = {'blockers': [{'message': 'First gate.'}, {'message': 'Second gate'}], 'paused_servers': 0, 'servers': 1}
    assert retriage_start.explain(start) == ' Provider calls cannot start now: First gate. Second gate.'
