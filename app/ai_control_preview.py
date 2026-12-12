"""Pure before/after comparison of the shared AI admission and spend controls.

Settings uses this to show what a proposed AI settings change would do before it is
saved, and to record any expansion in the audit trail. It reads nothing, writes
nothing and never contacts a provider. It describes the ceilings Mr Patchy's own
controls enforce; provider limits, finite concurrency, pause, lifecycle, roles and
data sharing apply in every mode and are not modelled here.
"""
import hashlib
import json
from decimal import Decimal, InvalidOperation

from .ai_control_status import AUTO_PLAN_HOURLY_LIMIT

FIELDS = ('ai_control_mode', 'ai_rate_per_hour', 'ai_daily_cap_usd', 'ai_budget_timezone',
          'ai_hourly_limit', 'ai_update_hourly_limit', 'ai_updates_enabled')
# The master AI switch is compared too: turning AI on starts paid provider calls, so it is an
# expansion. It is kept out of FIELDS because ceilings() and the stored-controls revision model
# only the admission/spend ceilings, and callers that compare controls alone need not supply it.
ENABLE_FIELD = 'ai_enabled'
PREVIEW_FIELDS = FIELDS + (ENABLE_FIELD,)
RATE_MODES = ('rate', 'rate_and_daily')
CAP_MODES = ('daily_cap', 'rate_and_daily')
MODE_LABELS = {
    'legacy': 'Legacy separate hourly limits',
    'rate': 'Shared smooth rate throttle',
    'daily_cap': 'Daily spend cap',
    'rate_and_daily': 'Rate throttle + daily spend cap',
    'unthrottled': 'Unthrottled by Mr Patchy',
}
PURPOSES = (
    ('triage', 'Process triage'),
    ('update_scoring', 'Update scoring'),
    ('automatic_plans', 'Automatic incident/startup plans'),
)
LIMITATION = ('Preview compares Mr Patchy rate and spend ceilings only. Provider limits, finite concurrency, '
              'global and per-server pause, lifecycle, roles and data sharing still apply in every mode. '
              'Saving an expansion requires the confirmation this preview returns.')


def _money(value):
    try:
        return Decimal(str(value)).quantize(Decimal('0.01'))
    except (InvalidOperation, TypeError, ValueError):
        return None


def ceilings(values):
    """Return per-purpose hourly start ceilings and the daily spend ceiling.

    ``None`` means Mr Patchy itself sets no ceiling; ``0`` means the purpose is off.
    In the rate modes every purpose draws from one shared rate, so the combined
    ceiling is that rate rather than the sum of the per-purpose figures.
    """
    mode = values['ai_control_mode']
    scoring_on = bool(values['ai_updates_enabled'])
    if mode == 'legacy':
        per = {'triage': int(values['ai_hourly_limit']),
               'update_scoring': int(values['ai_update_hourly_limit']) if scoring_on else 0,
               'automatic_plans': AUTO_PLAN_HOURLY_LIMIT}
        combined = sum(per.values())
    elif mode in RATE_MODES:
        rate = int(values['ai_rate_per_hour'])
        per = {'triage': rate, 'update_scoring': rate if scoring_on else 0, 'automatic_plans': rate}
        combined = rate
    else:
        per = {'triage': None, 'update_scoring': None if scoring_on else 0, 'automatic_plans': None}
        combined = None
    cap = _money(values['ai_daily_cap_usd']) if mode in CAP_MODES else None
    return {'mode': mode, 'mode_label': MODE_LABELS.get(mode, mode), 'hourly_starts': per,
            'combined_hourly_starts': combined, 'daily_cap_usd': None if cap is None else str(cap),
            'budget_timezone': values['ai_budget_timezone'] if mode in CAP_MODES else None}


def _more(after, before):
    """True when ``after`` admits more than ``before``; ``None`` is unlimited."""
    if after == before:
        return False
    if after is None:
        return True
    if before is None:
        return False
    return after > before


def _fmt_rate(value):
    return 'no Mr Patchy limit' if value is None else 'off' if value == 0 else f'{value}/hour'


def _fmt_cap(value):
    return 'no daily cap' if value is None else f'${value}/day'


def compare(stored, proposed):
    """Compare stored and proposed AI controls without side effects."""
    before_values = {key: stored[key] for key in FIELDS}
    after_values = before_values | {key: proposed[key] for key in FIELDS if key in proposed}
    before, after = ceilings(before_values), ceilings(after_values)
    effects = []

    def add(text, expands):
        effects.append({'text': text, 'expands': bool(expands)})

    if ENABLE_FIELD in stored and not stored[ENABLE_FIELD] and proposed.get(ENABLE_FIELD, stored[ENABLE_FIELD]):
        add('AI is enabled and Mr Patchy starts making paid provider calls within the ceilings below.', True)
    if before['mode'] != after['mode']:
        expands = after['mode'] == 'unthrottled'
        text = f"Admission mode changes from {before['mode_label']} to {after['mode_label']}."
        if after['mode'] == 'unthrottled':
            text += ' Mr Patchy rate and spend controls are removed.'
        elif before['mode'] == 'legacy':
            text += ' Hidden per-purpose hourly allowances are replaced by the controls below.'
        add(text, expands)
    if not before_values['ai_updates_enabled'] and after_values['ai_updates_enabled']:
        add('Automatic update scoring is enabled and starts making paid provider calls.', True)
    elif before_values['ai_updates_enabled'] and not after_values['ai_updates_enabled']:
        add('Automatic update scoring is disabled.', False)
    for key, label in PURPOSES:
        old, new = before['hourly_starts'][key], after['hourly_starts'][key]
        if old != new:
            if key == 'update_scoring' and \
                    bool(before_values['ai_updates_enabled']) != bool(after_values['ai_updates_enabled']):
                continue  # already explained by the enable/disable effect
            add(f'{label} start ceiling changes from {_fmt_rate(old)} to {_fmt_rate(new)}.', _more(new, old))
    old, new = before['combined_hourly_starts'], after['combined_hourly_starts']
    if old != new:
        add(f'Combined AI work start ceiling changes from {_fmt_rate(old)} to {_fmt_rate(new)}.', _more(new, old))
    old_cap, new_cap = before['daily_cap_usd'], after['daily_cap_usd']
    if old_cap != new_cap:
        old_d = None if old_cap is None else Decimal(old_cap)
        new_d = None if new_cap is None else Decimal(new_cap)
        add(f'Daily spend ceiling changes from {_fmt_cap(old_cap)} to {_fmt_cap(new_cap)}.', _more(new_d, old_d))
    if before['mode'] in CAP_MODES and after['mode'] in CAP_MODES and \
            before_values['ai_budget_timezone'] != after_values['ai_budget_timezone']:
        add(f"Daily budget reset timezone changes from {before_values['ai_budget_timezone']} to "
            f"{after_values['ai_budget_timezone']}. The budget window moves, so more spend may be admitted "
            'around the change.', True)
    expansions = [item['text'] for item in effects if item['expands']]
    return {'before': before, 'after': after, 'effects': effects, 'changed': bool(effects),
            'expands': bool(expansions), 'expansions': expansions, 'limitation': LIMITATION}


def audit_suffix(stored, proposed):
    """Return the audit detail suffix naming every expansion, or an empty string."""
    expansions = compare(stored, proposed)['expansions']
    return ('; expands AI admission or spend: ' + ' '.join(expansions)) if expansions else ''


def expansion_confirmation(stored_revision, expansions):
    """Return the opaque confirmation an expanding save must carry, or ``None``.

    It binds the stored controls revision to the exact expansion list, so it cannot
    be replayed after the stored controls change or used for a different expansion.
    It is a digest of non-secret values, not an authorization credential: the save
    still requires an authenticated administrator and CSRF protection.
    """
    if not expansions:
        return None
    payload = json.dumps([stored_revision, list(expansions)], separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(('mrpatchy-ai-expansion-v1:' + payload).encode()).hexdigest()


def legacy_migration(values):
    """Propose a shared smooth rate that replaces legacy allowances without expanding any.

    In the rate mode every purpose draws from one shared rate, so the proposal is the
    lowest enabled legacy per-purpose hourly ceiling: triage, update scoring (only
    while enabled) and the fixed automatic incident/startup plan allowance. Disabled
    update scoring is ignored because it stays off after the change. The proposal is
    only a suggestion; nothing is saved and the caller still previews and confirms.
    """
    current = {key: values[key] for key in FIELDS}
    legacy = ceilings(current | {'ai_control_mode': 'legacy'})['hourly_starts']
    enabled = {key: value for key, value in legacy.items() if value}
    rate = max(1, min(enabled.values())) if enabled else 1
    proposal = {'ai_control_mode': 'rate', 'ai_rate_per_hour': rate}
    preview = compare(current, proposal)
    return {'required': current['ai_control_mode'] == 'legacy', 'suggested_rate_per_hour': rate,
            'legacy_investigations_per_hour': int(current['ai_hourly_limit']),
            'legacy_scoring_batches_per_hour': int(current['ai_update_hourly_limit']),
            'legacy_hourly_starts': legacy, 'proposal': proposal,
            'proposal_expands': preview['expands'], 'proposal_expansions': preview['expansions']}


RESET_CARRYOVER = ('Spend keeps counting while the budget window it was admitted under is still open. '
                   'After its original window resets, spend counts only if it was made inside the active budget window. '
                   'Changing the timezone can bring already-reset spend back into the total or exclude spend counted '
                   'only in the current window. A later reset can keep spend made inside the proposed window counted '
                   'for longer. At the proposed reset, spend can still count if its original window is open.')


CAP_START = ('Calls made while uncapped are not recorded against a daily cap. The full cap, less any capped '
             'spend still counted in this window, is available until the proposed reset.')


def budget_reset(stored, proposed, now):
    """Return the concrete budget-window boundaries before and after a capped change, or ``None``.

    Disclosed when the proposed controls are capped and either the reset timezone changes or
    the mode enters a capped mode. Pure: ``now`` is supplied by the caller and nothing is read
    or written. It is kept out of the expansion texts so a confirmation never depends on the
    wall clock.
    """
    from .ai_budget import _window
    before_values = {key: stored[key] for key in FIELDS}
    after_values = before_values | {key: proposed[key] for key in FIELDS if key in proposed}
    before_capped = before_values['ai_control_mode'] in CAP_MODES
    if after_values['ai_control_mode'] not in CAP_MODES:
        return None
    if before_capped and before_values['ai_budget_timezone'] == after_values['ai_budget_timezone']:
        return None

    def window(name):
        start, reset = _window(now, name)
        return {'timezone': name, 'window_start': start, 'next_reset': reset}

    current = window(before_values['ai_budget_timezone']) if before_capped else None
    after = window(after_values['ai_budget_timezone'])
    return {'generated_at': now, 'current': current, 'proposed': after,
            'resets_sooner': bool(current and after['next_reset'] < current['next_reset']),
            # ``ai_budget._state`` also counts every row created inside the active window, so an
            # earlier start can recount already-reset spend at once and a later reset can keep
            # spend inside the proposed window counted past its original reset (#1269 review).
            'starts_earlier': bool(current and after['window_start'] < current['window_start']),
            'resets_later': bool(current and after['next_reset'] > current['next_reset']),
            'seconds_until_proposed_reset': max(0, int(after['next_reset'] - now)),
            'carryover': RESET_CARRYOVER if current else
            CAP_START}


HEADROOM_NOTE = ('Counted spend uses the same conservative ledger total as admission: settled calls count their '
                 'reconciled cost and every other unreleased call counts its full reservation. Admission still '
                 'checks the remaining headroom when each call is made, so other work can use it first. '
                 'Estimates are not provider invoices.')


def budget_after(session, stored, proposed, now):
    """Return the daily-cap headroom the proposed controls would leave, or ``None`` (#2782).

    Uses ``ai_budget.status``, the read-only total that admission uses, evaluated
    once with the saved controls and once with the proposed mode, cap and timezone.
    It never reserves, releases, writes or contacts a provider. ``None`` means the
    proposed mode has no daily cap. ``remaining_change_usd`` is ``None`` when the
    saved controls have no cap, because there is no current headroom to compare.
    """
    from . import ai_budget
    after_values = dict(stored) | {key: proposed[key] for key in FIELDS if key in proposed}
    if after_values['ai_control_mode'] not in CAP_MODES:
        return None
    after = ai_budget.status(session, now, settings=after_values)
    remaining = Decimal(after['remaining_usd'])
    change = None
    if stored['ai_control_mode'] in CAP_MODES:
        before = ai_budget.status(session, now, settings=dict(stored))
        change = ai_budget._money(remaining - Decimal(before['remaining_usd']))
    return {'cap_usd': after['cap_usd'], 'counted_usd': after['counted_usd'],
            'remaining_usd': after['remaining_usd'], 'next_reset': after['next_reset'],
            'exhausted': remaining <= 0, 'remaining_change_usd': change, 'note': HEADROOM_NOTE}
