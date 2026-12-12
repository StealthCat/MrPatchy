"""#2766: a connection test refused for daily-cap headroom names the amounts.

Scoring (#2733) and investigations (#2761) already explain a headroom refusal with
the quote, the remaining headroom and the cap. The connection test kept only the
generic sentence and the #2749 reset. Only the provider transport is a fixture.
"""
from decimal import Decimal

import pytest

from app import ai, main
from tests.test_ai_connection_test_over_cap import run_test, set_timezone
from tests.test_ai_daily_cap_billable_paths import (  # noqa: F401 - fixtures
    clock,
    configure,
    ledger_rows,
    refuse_transport,
    spend,
)

FIRST='The configured daily AI spend cap has no remaining safe reservation. No provider request was sent.'
RESET='The budget window resets at 2026-11-01 00:00 UTC; test again after the reset or raise the cap.'


def test_headroom_refusal_names_quote_remaining_cap_and_day(admin, clock, monkeypatch):
    configure(Decimal(1));spend('0.999999')
    refuse_transport(monkeypatch)
    detail, message=run_test(admin)
    for text in (detail, message):
        assert FIRST in text and RESET in text
        assert 'This connection test needs a conservative reservation of $' in text
        assert 'more than the $0.000001 that remained of the shared daily AI spend cap of $1 (UTC day)' in text
        assert 'Nothing was reserved.' in text
        assert 'Amounts are local estimates, not a provider invoice.' in text
        # Order: unchanged first sentence, amounts, then the actionable reset sentence.
        assert text.index(FIRST)<text.index('This connection test needs')<text.index(RESET)
        assert 'smaller than this connection test' not in text
    assert detail.startswith('Test failed for model gpt-6-luna. ')
    assert detail.endswith('Your saved model was not changed.')


def test_headroom_amounts_use_the_configured_budget_timezone(admin, clock, monkeypatch):
    configure(Decimal(1));set_timezone('Europe/Berlin');spend('0.999999')
    refuse_transport(monkeypatch)
    detail, _message=run_test(admin)
    assert 'of the shared daily AI spend cap of $1 (Europe/Berlin day)' in detail
    assert ledger_rows()==[]


def wait_error(headroom):
    error=ai.AIError(FIRST, policy_wait=True, retry_after=60)
    error.budget_wait_until=1793491200.0
    error.cap_exceeded=None
    error.headroom_wait=headroom
    return error


VALID=dict(quote=Decimal('0.0123'), remaining=Decimal('0.001'), cap=Decimal(1), timezone='UTC', reset=1793491200.0)


def test_valid_details_render_trimmed_amounts():
    text=main._ai_test_budget_refusal(wait_error(dict(VALID)), 'UTC')
    assert 'reservation of $0.0123, more than the $0.001 that remained of the shared daily AI spend cap of $1 (UTC day)' in text


@pytest.mark.parametrize('headroom', [
    None, 'quote', [], {},
    {**VALID, 'quote': None}, {**VALID, 'remaining': 'lots'}, {**VALID, 'cap': True},
    {**VALID, 'quote': Decimal('NaN')}, {**VALID, 'cap': Decimal('Infinity')}, {**VALID, 'remaining': Decimal('-1')},
    {**VALID, 'quote': 0.5}, {**VALID, 'timezone': ''}, {**VALID, 'timezone': 'UTC\nInjected'},
    {**VALID, 'timezone': 'Z'*65}, {key: value for key, value in VALID.items() if key!='timezone'},
])
def test_missing_or_malformed_details_keep_the_exact_current_text(headroom):
    assert main._ai_test_budget_refusal(wait_error(headroom), 'UTC')==FIRST+' '+RESET


def test_over_cap_and_other_waits_are_unchanged():
    over=wait_error(None);over.cap_exceeded=(Decimal(2), Decimal(1))
    assert main._ai_test_budget_refusal(over, 'UTC').startswith('The daily AI spend cap ($1.0000) is smaller than')
    # Rate, provider backoff, pause and budget-connection waits carry no budget reset.
    rate=ai.AIError('Shared AI rate gate is closed.', policy_wait=True, retry_after=30)
    rate.headroom_wait=dict(VALID)
    assert main._ai_test_budget_refusal(rate, 'UTC') is None
    assert main._ai_test_budget_refusal(ai.AIError('x'), 'UTC') is None
