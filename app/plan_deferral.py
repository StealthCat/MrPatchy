"""Job output for AI plan jobs re-queued by a controlled AI wait (#2745).

A plan job (security, startup or release) that capped admission refuses because
its conservative reservation exceeds the remaining daily-cap headroom is re-queued
until the cap resets. The generic wait text does not distinguish that from rate
or provider waits, so the job names the daily cap and the reset it waits for.
"""
import math
import time

from .ai import AIError
from .ai_budget import plan_headroom_explanation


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


def output(error, eligible):
    """Return the stored output for a deferred plan job; ``eligible`` is ``ai.defer_until``."""
    if not eligible:
        return GENERIC_PAUSED
    reset = _reset(error)
    if reset is None:
        return GENERIC_TIMED
    detail = plan_headroom_explanation(error)
    if detail:
        return detail
    when = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(reset))
    return ('AI planning is waiting for the daily AI spend cap: the remaining headroom does not cover '
        "this plan's conservative reservation."
        ' Nothing was reserved or sent. The plan stays queued, not discarded, and becomes eligible '
        f'again when the cap resets at {when}. Amounts are local estimates, not a provider invoice.')
