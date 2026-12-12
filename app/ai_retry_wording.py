"""Name the usage controls that still hold re-queued AI work (#2787).

Administrator retries queue work without sending a provider request; the worker's
admission check stays authoritative. The confirmation and the stored reason must
name only the controls of the saved ``ai_control_mode``. Hourly limits exist only
in legacy mode, matching ``aiAdmissionControl`` in ``app/static/fleet.js``.
Pure: reads nothing and writes nothing.
"""

_MODE_CONTROLS = {
    'legacy': 'legacy hourly limits',
    'rate': 'the shared rate throttle',
    'daily_cap': 'the daily spend cap',
    'rate_and_daily': 'the shared rate throttle and daily spend cap',
}


def still_applies(mode, data_sharing=True):
    """One sentence naming the gates that still apply under ``mode``.

    ``data_sharing`` is False for work, such as update scoring, that the
    evidence data-sharing setting does not gate.
    """
    gates = 'AI pause, data sharing' if data_sharing else 'AI pause'
    if mode == 'unthrottled':
        return f'Mr Patchy rate and spend limits are off (Unthrottled); {gates} and provider limits still apply.'
    control = _MODE_CONTROLS.get(mode, 'the configured AI usage limits')
    return f'{gates}, provider limits and {control} still apply.'
