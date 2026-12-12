"""Choose the systemd release that gates specifier expansion (roadmap F, #702).

``systemd_units.resolve`` takes an optional ``systemd_version``: the release of
the manager that will load the units. Specifier meanings changed across
releases, so a supplied release withholds every specifier it did not support
with today's meaning (``systemd_units.SPECIFIER_MIN_VERSION``).

The only release that answers "which manager loads these units" is the running
PID 1 manager's, which agents report as ``systemd_manager``. The installed
``systemctl`` client release (``systemctl_release``) can differ from it after a
package upgrade until the manager re-executes or the server reboots, so it is
never used here. When no running release was observed the gate supplies no
version and names the reason instead of guessing one.

Pure function over a validated persistence inventory: no I/O, no ``systemctl``
call, no safety verdict, and it never authorizes a response action.
"""
from __future__ import annotations

from typing import Any

from . import systemd_units

# Why no release was supplied, keyed by the stored ``systemd_manager`` state.
REASONS = {
    'not_reported': 'running manager release not reported by this agent version',
    'not_booted': 'not booted with systemd; no running manager',
    'unavailable': 'running manager release unavailable',
    'unrecognized': 'running manager version unrecognized',
}


def gate(inventory: Any) -> dict[str, Any]:
    """Return the specifier gate input for one stored persistence inventory.

    ``state`` is ``applied`` when the running manager release was observed:
    ``systemd_version`` is that release, to pass to ``systemd_units.resolve``,
    and ``withheld`` lists, sorted, the specifiers that release did not support
    with today's meaning. Otherwise ``state`` is ``not_applied``,
    ``systemd_version`` is None, ``withheld`` is empty and ``reason`` names why.
    """
    manager = inventory.get('systemd_manager') if isinstance(inventory, dict) else None
    if manager is None:
        state = 'not_reported'
    elif isinstance(manager, dict) and manager.get('state') in REASONS:
        state = manager['state']
    elif (isinstance(manager, dict) and manager.get('state') == 'observed'
          and type(manager.get('release')) is int
          and 0 < manager['release'] <= systemd_units.MAX_SYSTEMD_VERSION):
        release = manager['release']
        withheld = sorted(k for k, minimum in systemd_units.SPECIFIER_MIN_VERSION.items() if release < minimum)
        return {'state': 'applied', 'systemd_version': release, 'source': 'running_manager',
                'withheld': withheld, 'reason': None,
                'authorizes_response': False}
    else:
        # A shape persistence.validate would reject: never guess a release from it.
        state = 'unrecognized'
    return {'state': 'not_applied', 'systemd_version': None, 'source': None,
            'withheld': [], 'reason': REASONS[state], 'authorizes_response': False}


def label(result: dict[str, Any]) -> str:
    """One Coverage-table phrase for a ``gate`` result."""
    if result['state'] != 'applied':
        return 'specifier gate not applied: no running manager release'
    if not result['withheld']:
        return 'specifier gate: every version-dependent specifier is supported by this release'
    names = ' '.join('%' + k for k in result['withheld'])
    return f"specifier gate: {names} stay unexpanded for release {result['systemd_version']}"
