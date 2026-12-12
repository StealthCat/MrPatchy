"""Read-only summary of AI work blocked because its reservation exceeded the whole daily cap (#2753).

Process triage (#1003, #2738) and update scoring (#2730) block a call whose own
conservative reservation is larger than the whole daily cap. The block is bound to
the model/key signature, so raising the cap does not unblock that work. The
administrator still has to use Retry blocked investigations or Retry blocked scores.

The AI controls preview uses ``summary`` to say how much work the current cap blocks
and how much of it would fit under a proposed cap. It only reads. It never retries,
unblocks, reserves spend, writes audit records or contacts a provider. A fit means
only that the recorded quote is no larger than the proposed whole cap. The recorded
quote is rounded for display, so a fit also requires the largest amount that could
round to it to be within the cap. Admission
still checks the remaining headroom, pause, lifecycle and data sharing at the time
of the call.
"""
import re
import time
from decimal import Decimal, InvalidOperation

from sqlalchemy import select

from . import ai_retry, scoring_block_notifications, triage_block_notifications
from .ai_control_preview import CAP_MODES, _money
from .db import Behavior
from .update_scores import UpdateScore

# Every over-cap explanation starts with this text (ai_retry.over_cap and its follow-up
# variant, update_scores.over_cap_explanation). Other blocked causes never do.
PREFIX = 'The daily spend cap ($'
_QUOTE = re.compile(r'^The daily spend cap \(\$[0-9]+(?:\.[0-9]+)?\) is smaller than this [^$]*?'
                    r'reservation \(\$([0-9]+(?:\.[0-9]+)?)\)')
NOTE = ('Saving does not unblock this work. After saving, use Retry blocked investigations or Retry blocked '
        'scores. Admission still checks the remaining daily headroom, pause, lifecycle and data sharing, so '
        'work that fits the whole cap can still wait for the reset.')


def quote(text):
    """Return the recorded reservation quote from an over-cap explanation, or ``None``.

    The quote is the rounded display value. Use ``upper_bound`` before comparing it with a cap.
    """
    match = _QUOTE.match(text or '')
    if not match:
        return None
    try:
        return Decimal(match.group(1))
    except InvalidOperation:
        return None


def upper_bound(value):
    """Return the largest reservation that could display as the rounded ``value``.

    Producers write the quote with a fixed number of decimal places, so the real
    reservation can be up to half a unit of the last shown place larger. A real
    $1.00004 is shown as $1.0000 and must not count as fitting a $1.00 cap.
    """
    exponent = value.as_tuple().exponent
    return value + Decimal(5).scaleb(exponent - 1) if exponent < 0 else value + Decimal('0.5')


def _proposed_cap(values):
    """Return the proposed whole cap as a Decimal, or ``None`` when the proposed mode has no daily cap."""
    if values.get('ai_control_mode') not in CAP_MODES:
        return None
    try:
        return Decimal(str(values['ai_daily_cap_usd']))
    except (InvalidOperation, KeyError, TypeError, ValueError):
        return None


def _tally(texts, cap, capped):
    blocked = fit = unknown = 0
    for text in texts:
        blocked += 1
        value = quote(text)
        if value is None:
            unknown += 1
        elif not capped or upper_bound(value) <= cap:
            fit += 1
    return {'blocked': blocked, 'would_fit': fit, 'quote_unknown': unknown}


def _investigation_reasons(session, cfg, now):
    if not cfg.get('ai_enabled'):
        return []
    signature = ai_retry.configuration(session)
    TR = ai_retry.TriageRetry
    return list(session.scalars(
        select(TR.reason).select_from(Behavior).join(TR, TR.subject == Behavior.id).where(
            triage_block_notifications._blocked(signature, now), TR.reason.startswith(PREFIX, autoescape=True))))


def _score_explanations(session, cfg):
    query, _ = scoring_block_notifications._blocked_query(session, cfg, (UpdateScore.explanation,))
    if query is None:
        return []
    return list(session.scalars(query.where(UpdateScore.explanation.startswith(PREFIX, autoescape=True))))


def summary(session, stored, proposed, now=None):
    """Summarize stored over-cap blocks against the proposed controls, or return ``None``.

    ``stored`` is the saved configuration, which defines the current model/key signature
    and which servers count. ``proposed`` holds the posted control fields. The proposed
    cap applies only when the proposed mode has a daily cap. Without one, all blocked
    work fits.
    """
    now = time.time() if now is None else now
    values = dict(stored) | {key: value for key, value in proposed.items()
                             if key in ('ai_control_mode', 'ai_daily_cap_usd')}
    cap = _proposed_cap(values)
    capped = values.get('ai_control_mode') in CAP_MODES
    if capped and cap is None:
        return None
    investigations = _tally(_investigation_reasons(session, stored, now), cap, capped)
    scores = _tally(_score_explanations(session, stored), cap, capped)
    if not investigations['blocked'] and not scores['blocked']:
        return None
    return {'investigations': investigations, 'update_scores': scores,
            'proposed_daily_cap_usd': None if cap is None else str(_money(cap)), 'note': NOTE}
