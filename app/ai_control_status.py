"""Redacted, read-only status for shared AI provider-call controls."""
import time
from decimal import Decimal, InvalidOperation

from . import (ai_admission, ai_budget, ai_credential_notifications, ai_policy, ai_pricing, ai_provider_backoff,
               budget_headroom_notifications)
from .db import Setting, config


LIMITATIONS = [
    'A call-specific conservative price quote can still refuse capped admission.',
    'Provider policy, finite concurrency, per-server pause and lifecycle checks still apply.',
]
AUTO_PLAN_HOURLY_LIMIT = 10


PRICING_MESSAGES = {
    'catalog': 'The current public-price catalog is not currently valid, so capped admission cannot reserve spend for any call.',
    'model': 'The saved model has no verified catalog price, so capped admission cannot reserve spend for it.',
}

CREDENTIAL_MESSAGE = ('The saved API key cannot be decrypted with this controller\'s encryption key. Restore the '
                      'matching encryption key or save the API key again before provider calls can start.')
PROVIDER_WAIT_REASONS = (
    ai_provider_backoff.RETRY_AFTER_REASON,
    ai_provider_backoff.TRANSIENT_REASON,
    ai_provider_backoff.CAPPED_REASON,
)
GENERIC_PROVIDER_WAIT = 'Shared provider backoff is waiting after a transient failure.'


def _money_exhausted(value):
    try:
        return Decimal(str(value)) <= 0
    except (InvalidOperation, TypeError, ValueError):
        # Malformed status must never be presented as permission to start a paid call.
        return True


def snapshot(session, now=None):
    """Return every observable global blocker without exposing request data."""
    now = time.time() if now is None else now
    settings = config(session)
    admission = ai_admission.status(session, settings=settings)
    budget = ai_budget.status(session, now, settings=settings)
    provider = ai_provider_backoff.status(session, now)
    blockers = []

    def add(code, message, next_at=None, recheck_at=None):
        blockers.append({'code': code, 'message': message, 'next_at': next_at, 'recheck_at': recheck_at})

    if settings['ai_integration_paused']:
        add('paused', ai_policy.GLOBAL_PAUSE_MESSAGE)
    elif not settings['ai_enabled']:
        add('disabled', 'Central AI provider calls are disabled by an administrator.')
    if not settings['ai_model'] or session.get(Setting, 'openai_key') is None:
        add('configuration', 'A saved model and API key are required before provider calls can start.')
    elif ai_credential_notifications.state(session)[0] == 'unreadable':
        add('credential', CREDENTIAL_MESSAGE)
    if settings['ai_enabled'] and budget['enabled'] and settings['ai_model']:
        # Disabled AI is already explained by the `disabled` gate (#735 criterion 2).
        # Capped admission must quote every paid call from the effective catalog;
        # an unpriced model or a stale catalog refuses all of them indefinitely.
        pricing = ai_pricing.model_status(settings['ai_model'], now)
        if not pricing['ok']:
            add('pricing', PRICING_MESSAGES[pricing['code']])
        else:
            # A cap below the smallest paid call can never admit one, in any window (#2737).
            floor = budget_headroom_notifications.cap_below_minimum(settings['ai_model'], settings['ai_daily_cap_usd'], now)
            if floor is not None:
                add('daily_cap_below_minimum', 'The daily spend cap of $' + ai_budget._money(Decimal(str(
                    settings['ai_daily_cap_usd']))) + ' is smaller than the smallest conservative reservation of $' +
                    ai_budget._money(floor['amount_usd']) + ' that any paid AI call with the saved model needs, so '
                    'no paid call can be admitted and the daily reset does not help. Raise the cap, change the model '
                    'or change the mode.')
    if provider['blocked']:
        reason = provider['reason']
        message = reason if reason in PROVIDER_WAIT_REASONS else GENERIC_PROVIDER_WAIT
        add('provider_backoff', message, provider['next_at'])
    if admission['mode'] in ('rate', 'rate_and_daily') and admission['next_at'] and admission['next_at'] > now:
        add('rate_throttle', 'The shared smooth-rate throttle is waiting for its next start.', admission['next_at'])
    if budget['enabled'] and _money_exhausted(budget['remaining_usd']):
        if budget['next_reset_authoritative']:
            add('daily_cap', 'The daily spend cap has no remaining recorded headroom.', budget['next_reset'])
        else:
            add('daily_cap', 'The daily spend cap has no remaining recorded headroom; retained prior windows make the configured reset a recheck boundary only.',
                recheck_at=budget['next_reset'])

    indefinite = any(item['next_at'] is None for item in blockers)
    finite = [item['next_at'] for item in blockers if item['next_at'] is not None]
    return {
        'generated_at': now,
        'mode': admission['mode'],
        'can_start_now': not blockers,
        'next_start_at': None if indefinite or not finite else max(finite),
        'blockers': blockers,
        # Per-purpose holds only; they never widen or narrow the global gates.
        'purpose_limits': [],
        'limitations': LIMITATIONS,
    }
