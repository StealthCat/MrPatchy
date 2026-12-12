"""Job output for AI plan jobs re-queued by a controlled AI wait (#2745).

A plan job (security, startup or release) that capped admission refuses because
its conservative reservation exceeds the remaining daily-cap headroom is re-queued
until the cap resets. The generic wait text does not distinguish that from rate
or provider waits, so the job names the daily cap and the reset it waits for.
"""
from decimal import Decimal, InvalidOperation
import math
import time

from .ai import AIError


GENERIC_TIMED = 'AI planning remains queued until the saved shared eligibility time.'
GENERIC_PAUSED = 'AI planning remains queued until AI is resumed for this server and globally.'


def _reset(error):
    """Return the admission reset of a headroom-only daily-cap refusal, else None."""
    if not isinstance(error, AIError) or not error.policy_wait:
        return None
    # A quote above the whole cap is not a headroom wait (#2730/#2734).
    if getattr(error, 'cap_exceeded', None) is not None:
        return None
    reset = getattr(error, 'budget_wait_until', None)
    if type(reset) not in (int, float) or not math.isfinite(reset) or reset <= 0:
        return None
    return reset


def _money(value):
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    return amount if amount.is_finite() and amount >= 0 else None


def _display(amount):
    # Preserve sub-cent headroom without rounding a positive balance to zero.
    rounded = f'{amount:.4f}'
    return rounded if Decimal(rounded) == amount else format(amount, 'f').rstrip('0')


def _amounts(error):
    """Optional amounts when admission attached the #2733 headroom detail."""
    detail = getattr(error, 'headroom_wait', None)
    if not isinstance(detail, dict):
        return ''
    quote, remaining, cap = (_money(detail.get(key)) for key in ('quote', 'remaining', 'cap'))
    timezone = detail.get('timezone')
    if None in (quote, remaining, cap) or not isinstance(timezone, str) or not timezone or len(timezone) > 64:
        return ''
    return (f' This plan needs ${_display(quote)}; ${_display(remaining)} of the ${_display(cap)} daily cap '
        f'({timezone} day) remained at admission.')


def output(error, eligible):
    """Return the stored output for a deferred plan job; ``eligible`` is ``ai.defer_until``."""
    if not eligible:
        return GENERIC_PAUSED
    reset = _reset(error)
    if reset is None:
        return GENERIC_TIMED
    when = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(reset))
    return ('AI planning is waiting for the daily AI spend cap: the remaining headroom does not cover '
        "this plan's conservative reservation." + _amounts(error) +
        ' Nothing was reserved or sent. The plan stays queued, not discarded, and becomes eligible '
        f'again when the cap resets at {when}. Amounts are local estimates, not a provider invoice.')
