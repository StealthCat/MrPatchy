"""Pure GDM ``custom.conf`` display contract (roadmap F slice, #2317, part of #1405).

Takes the captured text of GDM's configuration files and says which displays
GDM 46.2 starts and therefore which login-script phases of
``app/gdm_scripts.py`` can run: whether ``Init`` can run at all, whether local
displays start, and whether non-local displays can pass a remote host to
``PostLogin``, ``PreSession`` and ``PostSession``.

Semantics follow GDM 46.2 with glib 2.80:

* ``common/gdm-settings.c`` loads two GKeyFile backends: the runtime file
  (``GDM_RUNTIME_CONF``, ``/run/gdm/custom.conf``) first, then
  ``GDM_CUSTOM_CONF`` (``/etc/gdm3/custom.conf`` on Ubuntu, ``/etc/gdm3/daemon.conf``
  on Debian, ``<GDMCONFDIR>/custom.conf`` upstream). The first backend whose
  key file has the key wins; otherwise the schema default from
  ``data/gdm.schemas.in`` applies. ``g_key_file_get_value`` returns the raw
  value, without unescaping.
* ``gdm_settings_parse_value_as_boolean`` accepts ``true``/``false`` in any
  case, and ``1``/``0``. Any other value fails and leaves the caller's initial
  value unchanged: ``FALSE`` for ``WaylandEnable``, ``XorgEnable``,
  ``xdmcp/Enable`` and ``RemoteLoginEnable``, ``TRUE`` for ``ShowLocalGreeter``.
* ``get_preferred_display_server()`` in ``daemon/gdm-local-display-factory.c``
  yields ``wayland``, ``xorg``, ``legacy-xorg`` or ``none`` from
  ``WaylandEnable``, ``XorgEnable`` and ``PreferredDisplayServer``. ``none``
  creates no local display.
* Only ``daemon/gdm-legacy-display.c`` creates the daemon-started Xorg server
  (``GdmServer``) whose ready handler runs ``<GDMCONFDIR>/Init``. A local seat
  gets one when the preferred server is ``legacy-xorg``, or when GDM was built
  without the user display server. ``wayland`` and ``xorg`` with the user display
  server never run ``Init``. XDMCP and remote-login displays never run it.
* ``daemon/gdm-manager.c`` starts the local display factory only when XDMCP is
  off or ``xdmcp/ShowLocalGreeter`` is true. XDMCP displays exist only when
  ``xdmcp/Enable`` is true and GDM was built with libXdmcp. Remote-login displays
  exist when ``RemoteLoginEnable`` is true. Both are non-local, so the session
  worker passes their host name to the session phases.

It performs no I/O, never runs a command and never authorizes a response
action. Every unknown, malformed or over-cap input, and every line this strict
GKeyFile subset does not accept, becomes an explicit coverage gap and never
yields a complete result.
"""
from __future__ import annotations

import re
from typing import Any

CONTRACT_VERSION = 1
MAX_TEXT = 256 * 1024
MAX_LINES = 4096
MAX_GAPS = 256

FILE_STATES = ('present', 'absent', 'unknown')
SOURCES = ('runtime_conf', 'custom_conf')
DISPLAY_SERVERS = ('wayland', 'xorg', 'legacy-xorg', 'none')

# key -> (signature, schema default, initial value when parsing fails)
KEYS: dict[str, tuple[str, str, Any]] = {
    'daemon/WaylandEnable': ('b', 'true', False),
    'daemon/XorgEnable': ('b', 'true', False),
    'daemon/PreferredDisplayServer': ('s', 'wayland', None),
    'daemon/RemoteLoginEnable': ('b', 'true', False),
    'xdmcp/Enable': ('b', 'false', False),
    'xdmcp/ShowLocalGreeter': ('b', 'true', True),
}
BUILD_FACTS = ('user_display_server', 'xdmcp')

_GROUP = re.compile(r'\[([^\[\]\x00-\x1f\x7f]+)\]')
_KEY = re.compile(r'[A-Za-z0-9-]+')
_LOCALE_KEY = re.compile(r'[A-Za-z0-9-]+\[[A-Za-z0-9_.@-]+\]')
_BLANK = ' \t'


class Invalid(ValueError):
    """An observation that cannot be interpreted safely."""


def _gap(gaps: list[dict[str, Any]], code: str, **detail: Any) -> None:
    if len(gaps) < MAX_GAPS:
        gaps.append({'code': code, **detail})
    elif gaps[-1]['code'] != 'gaps_truncated':
        gaps[-1] = {'code': 'gaps_truncated'}


def parse_keyfile(text: str, source: str, gaps: list[dict[str, Any]]) -> dict[tuple[str, str], str] | None:
    """Return ``{(group, key): raw value}`` for a strict GKeyFile subset, or None.

    Accepted lines: blank, ``#`` comments, ``[group]`` headers and ``key=value``
    pairs inside a group, with blanks and tabs around them. A later duplicate
    key wins and a repeated group continues the earlier one, as in GKeyFile.
    Localised keys (``key[locale]``) are kept apart from the plain key. Any other
    line makes the whole file a gap, because GKeyFile would refuse to load it.
    """
    if len(text) > MAX_TEXT:
        _gap(gaps, 'config_over_cap', source=source, limit=MAX_TEXT)
        return None
    lines = text.split('\n')
    if len(lines) > MAX_LINES:
        _gap(gaps, 'config_over_cap', source=source, limit=MAX_LINES)
        return None
    values: dict[tuple[str, str], str] = {}
    group: str | None = None
    for number, line in enumerate(lines, 1):
        if '\r' in line or '\0' in line or any(ord(c) < 32 and c != '\t' for c in line):
            _gap(gaps, 'config_line_not_parsed', source=source, line=number)
            return None
        body = line.strip(_BLANK)
        if not body or line.lstrip(_BLANK).startswith('#'):
            continue
        if body.startswith('['):
            match = _GROUP.fullmatch(body)
            if not match:
                _gap(gaps, 'config_line_not_parsed', source=source, line=number)
                return None
            group = match.group(1)
            continue
        key, sep, value = line.lstrip(_BLANK).partition('=')
        key = key.rstrip(_BLANK)
        value = value.lstrip(_BLANK)
        if not sep or group is None or not (_KEY.fullmatch(key) or _LOCALE_KEY.fullmatch(key)) \
                or value != value.rstrip(_BLANK) or '\\' in value:
            _gap(gaps, 'config_line_not_parsed', source=source, line=number)
            return None
        values[(group, key)] = value
    return values


def _parse_bool(value: str) -> bool | None:
    if value.lower() == 'true' or value == '1':
        return True
    if value.lower() == 'false' or value == '0':
        return False
    return None


def _file(value: Any) -> dict[str, Any]:
    if value is None:
        return {'state': 'unknown', 'text': None}
    if not isinstance(value, dict) or value.get('state') not in FILE_STATES \
            or not set(value) <= {'state', 'text'}:
        raise Invalid('invalid configuration file observation')
    text = value.get('text')
    if value['state'] == 'present':
        if not isinstance(text, str):
            raise Invalid('present configuration file without text')
    elif text is not None:
        raise Invalid('text supplied for a file that is not present')
    return {'state': value['state'], 'text': text}


def _build(value: Any) -> dict[str, bool | None]:
    if value is None:
        value = {}
    if not isinstance(value, dict) or not set(value) <= set(BUILD_FACTS) \
            or any(v is not None and type(v) is not bool for v in value.values()):
        raise Invalid('invalid build facts')
    return {fact: value.get(fact) for fact in BUILD_FACTS}


def evaluate(observation: Any) -> dict[str, Any]:
    """Return GDM's effective display settings and which script phases can run.

    ``observation`` is ``{'custom_conf': file, 'runtime_conf': file, 'build': facts}``.
    A file is ``{'state': 'present', 'text': str}``, ``{'state': 'absent'}`` or
    ``{'state': 'unknown'}``; a missing file is unknown. ``build`` gives
    ``user_display_server`` and ``xdmcp`` (built with libXdmcp) as booleans; a
    missing fact is unknown and is a gap only where it changes the result.
    """
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {'contract_version': CONTRACT_VERSION, 'complete': False, 'settings': {},
                              'display_server': None, 'local_displays': None, 'init': None,
                              'xdmcp_displays': None, 'remote_login_displays': None, 'phases': {},
                              'authorizes_response': False, 'gaps': gaps}
    try:
        if not isinstance(observation, dict) or not set(observation) <= {'custom_conf', 'runtime_conf', 'build'}:
            raise Invalid('invalid observation')
        files = {source: _file(observation.get(source)) for source in SOURCES}
        build = _build(observation.get('build'))
    except Invalid as exc:
        _gap(gaps, 'invalid_observation', detail=str(exc))
        return result

    backends: list[tuple[str, dict[tuple[str, str], str] | None]] = []
    for source in SOURCES:  # the runtime file is consulted first
        obs = files[source]
        if obs['state'] == 'unknown':
            _gap(gaps, 'config_not_observed', source=source)
            backends.append((source, None))
        elif obs['state'] == 'absent':
            backends.append((source, {}))
        else:
            backends.append((source, parse_keyfile(obs['text'], source, gaps)))

    settings: dict[str, dict[str, Any]] = {}
    for name, (signature, default, initial) in KEYS.items():
        group, key = name.split('/')
        raw, origin = None, None
        for source, values in backends:
            if values is None:
                break  # an unread backend could hold the key
            if (group, key) in values:
                raw, origin = values[(group, key)], source
                break
        else:
            raw, origin = default, 'default'
        if origin is None:
            settings[name] = {'value': None, 'raw': None, 'source': None, 'valid': None}
            continue
        if signature == 'b':
            parsed = _parse_bool(raw)
            settings[name] = {'value': initial if parsed is None else parsed, 'raw': raw, 'source': origin,
                              'valid': parsed is not None}
        else:
            settings[name] = {'value': raw, 'raw': raw, 'source': origin, 'valid': True}
    result['settings'] = settings

    def value(name: str) -> Any:
        return settings[name]['value'] if settings[name]['source'] is not None else None

    wayland, xorg = value('daemon/WaylandEnable'), value('daemon/XorgEnable')
    preferred = value('daemon/PreferredDisplayServer')
    server: str | None = None
    if wayland is not None and xorg is not None:
        if wayland and not xorg:
            server = 'wayland'
        elif not wayland and not xorg:
            server = 'none'
        elif preferred is None:
            server = None
        elif preferred == 'wayland':
            server = 'wayland' if wayland else 'xorg'
        elif preferred == 'xorg':
            server = 'xorg' if xorg else 'wayland'
        elif preferred == 'legacy-xorg':
            server = 'legacy-xorg'  # xorg is enabled on this path
        else:
            server = 'none'
    result['display_server'] = server

    xdmcp_enabled, show_local = value('xdmcp/Enable'), value('xdmcp/ShowLocalGreeter')
    factory_started: bool | None = None
    if xdmcp_enabled is False or show_local is True:
        factory_started = True
    elif xdmcp_enabled is True and show_local is False:
        factory_started = False
    local: bool | None = None
    if factory_started is False or server == 'none':
        local = False
    elif factory_started and server is not None:
        local = True
    result['local_displays'] = local

    init_runs: bool | None = None
    init_reason = None
    if local is False:
        init_runs, init_reason = False, 'no_local_displays'
    elif local and server == 'legacy-xorg':
        init_runs, init_reason = True, 'legacy_xorg_display_on_seat0'
    elif local and server in ('wayland', 'xorg'):
        uds = build['user_display_server']
        if uds is True:
            init_runs, init_reason = False, 'user_display_server'
        elif uds is False:
            init_runs, init_reason = True, 'legacy_xorg_display_without_user_display_server'
        else:
            _gap(gaps, 'build_fact_not_observed', fact='user_display_server')
    result['init'] = {'runs': init_runs, 'reason': init_reason}

    xdmcp: bool | None = None
    if xdmcp_enabled is False:
        xdmcp = False
    elif xdmcp_enabled is True:
        xdmcp = build['xdmcp']
        if xdmcp is None:
            _gap(gaps, 'build_fact_not_observed', fact='xdmcp')
    result['xdmcp_displays'] = xdmcp
    remote = value('daemon/RemoteLoginEnable')
    result['remote_login_displays'] = remote

    non_local = None if xdmcp is None or remote is None else bool(xdmcp or remote)
    session_phases: bool | None
    if local or non_local:
        session_phases = True
    elif local is False and non_local is False:
        session_phases = False
    else:
        session_phases = None
    result['phases'] = {
        'Init': {'can_run': init_runs, 'remote_host_used': False},
        **{phase: {'can_run': session_phases, 'remote_host_used': non_local}
           for phase in ('PostLogin', 'PreSession', 'PostSession')},
    }
    for name, entry in settings.items():
        if entry['valid'] is False:
            # GDM's behaviour is still determined (the initial value); report the typo.
            entry['note'] = 'unparsed_boolean_kept_initial_value'
    if server is None and not any(g['code'] in ('config_not_observed', 'config_line_not_parsed', 'config_over_cap')
                                  for g in gaps):
        _gap(gaps, 'display_server_undetermined')
    result['complete'] = not gaps and None not in (server, local, init_runs, xdmcp, remote)
    return result
