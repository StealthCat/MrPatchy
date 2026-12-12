"""Capped admission keeps payload-only work out of the fleet budget lock (#2183).

``reserve()`` must still re-read config and the price catalog after waiting for
``ai-shared-budget``, but the input-token bound depends only on the payload and
the catalog row can be read through the session it already holds.
"""
from decimal import Decimal
import json

import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError

from app import ai, ai_budget, ai_pricing
from app.db import Session
from tests.test_ai_budget import configure, payload

MARKER = 'reserve-critical-section-evidence'


@pytest.fixture
def held(monkeypatch):
    """Track whether the real shared budget lock is currently held."""
    state = {'held': False}
    real_lock = ai_budget.Lock

    class Tracked:
        def __init__(self, name):
            self.name, self.inner = name, real_lock(name)

        def __enter__(self):
            value = self.inner.__enter__()
            if self.name == 'ai-shared-budget':
                state['held'] = True
            return value

        def __exit__(self, *exc):
            if self.name == 'ai-shared-budget':
                state['held'] = False
            return self.inner.__exit__(*exc)

    monkeypatch.setattr(ai_budget, 'Lock', Tracked)
    return state


def evidence_payload():
    return {**payload(), 'input': MARKER + ' ' + 'x' * 4096}


def test_payload_is_serialized_before_the_budget_lock(admin, monkeypatch, held):
    configure(cap=Decimal(1))
    serialized = []
    real_json = ai_pricing.json

    class Spy:
        def __getattr__(self, name):
            return getattr(real_json, name)

        @staticmethod
        def dumps(value, *args, **kwargs):
            if isinstance(value, dict) and MARKER in str(value.get('input', '')):
                serialized.append(held['held'])
            return real_json.dumps(value, *args, **kwargs)

    monkeypatch.setattr(ai_pricing, 'json', Spy())
    request = evidence_payload()
    with ai_pricing.call_snapshot(eager=False):
        identifier = ai_budget.reserve(request)

    assert identifier and serialized == [False]
    expected = ai_pricing.reservation(request)
    with Session() as session:
        row = session.get(ai_budget.BudgetEntry, identifier)
        assert row.reservation_usd == expected['amount_usd'] and row.status == 'reserved'


def test_one_session_is_opened_while_the_budget_lock_is_held(admin, held):
    configure(cap=Decimal(1))
    sessions = set()

    def begin(session, transaction, connection):
        if held['held']:
            sessions.add(id(session))

    event.listen(Session, 'after_begin', begin)
    try:
        # Provider requests admit inside a deferred per-call price snapshot (ai.request).
        with ai_pricing.call_snapshot(eager=False):
            identifier = ai_budget.reserve(evidence_payload())
    finally:
        event.remove(Session, 'after_begin', begin)
    assert identifier and len(sessions) == 1


def test_precomputed_ceiling_matches_the_inline_quote(client, monkeypatch):
    monkeypatch.setattr(ai_pricing, 'EXPIRES_AT', ai_pricing.EXPIRES_AT + 10 ** 9)
    request = evidence_payload()
    ceiling = ai_pricing.input_ceiling(request)
    assert ceiling == len(json.dumps({'input': request['input']}, sort_keys=True,
                                     separators=(',', ':')).encode('utf-8'))
    with ai_pricing.measured_input(request, ceiling):
        assert ai_pricing.reservation(request) == ai_pricing.reservation(dict(request))
    # The same payload object reuses the measurement; another object is measured itself.
    with ai_pricing.measured_input(request, 1):
        assert ai_pricing.reservation(request)['input_token_ceiling'] == 1
        assert ai_pricing.reservation(dict(request))['input_token_ceiling'] == ceiling


@pytest.mark.parametrize('request_, reason', [
    ({**payload(), 'input': {object()}}, 'cannot be bounded'),
    ({**payload(), 'input': 'x' * 300_000}, 'Long-context pricing'),
    ({**payload(), 'tools': [{'type': 'web_search'}], 'input': {object()}}, 'Tool fees'),
])
def test_precomputed_ceiling_keeps_rejection_reasons(client, monkeypatch, request_, reason):
    monkeypatch.setattr(ai_pricing, 'EXPIRES_AT', ai_pricing.EXPIRES_AT + 10 ** 9)
    inline = ai_pricing.reservation(request_)
    with ai_pricing.measured_input(request_, ai_pricing.input_ceiling(request_)):
        measured = ai_pricing.reservation(request_)
    assert inline == measured and not measured['ok'] and reason in measured['reason']


def test_unreadable_catalog_under_the_lock_fails_closed(admin, monkeypatch, held):
    configure(cap=Decimal(1))
    real_read = ai_pricing._stored_value

    def read(session=None):
        if held['held']:
            raise OperationalError('SELECT settings', {}, Exception('connection lost'))
        return real_read() if session is None else real_read(session)

    monkeypatch.setattr(ai_pricing, '_stored_value', read)
    with pytest.raises(ai.AIError, match='no provider request was sent'), ai_pricing.call_snapshot(eager=False):
        ai_budget.reserve(evidence_payload())
    with Session() as session:
        assert session.query(ai_budget.BudgetEntry).count() == 0
