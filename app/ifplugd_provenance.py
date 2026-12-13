"""Pure package-provenance contract for ifplugd's root action programs (roadmap F, #1377 increment 9).

``ifplugd`` runs its action program as root on every link up and down (see ``app/ifplugd_actions``).
The stock ``/etc/ifplugd/ifplugd.action`` hands the event to ``run-parts`` over
``/etc/ifplugd/action.d``. The init script ``/etc/init.d/ifplugd`` and the udev agent source
``/etc/default/ifplugd`` for each daemon's ``ARGS``, which can name another action program with
``-r``. This module classifies where each of those files came from, using the shared Debian
package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed file, plus ``dpkg-query -S``
  and ``dpkg-query -W ${Conffiles}`` output, and returns one ``app/startup_provenance.classify()``
  record per file.
- ``program_origins`` joins an ``app/ifplugd_actions.resolve()`` result with those records. It says,
  for the action program and every ``action.d`` program that runs, which file it is and that file's
  provenance class, and it lists programs in ``custom``, ``modified``, ``unverifiable`` or
  unclassified files for review. It also reports the provenance of ``/etc/default/ifplugd``, which
  chose the daemon's ``ARGS``.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable``. ``safety`` stays
``not_assessed`` and ``authorizes_response`` is always false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, ifplugd 0.28-19.7 from noble/universe):

- ``dpkg-query -S`` prints ``ifplugd: <path>`` for ``/etc/ifplugd/ifplugd.action``,
  ``/etc/ifplugd/action.d/ifupdown`` and ``/etc/init.d/ifplugd``. It prints ``no path found`` for
  ``/etc/default/ifplugd`` and ``/etc/ifplugd/ifplugd.conf`` and exits 1.
- ``dpkg-query -W`` lists those three package files as ifplugd conffiles, with
  ``/etc/apm/scripts.d/ifplugd`` and ``/etc/pm/sleep.d/74ifplugd``, which this contract ignores.
- No package owns ``/etc/default/ifplugd`` or ``/etc/ifplugd/ifplugd.conf``. The ifplugd
  ``postinst configure`` rewrites both on every install and upgrade: ``ifplugd.conf`` as a one-line
  deprecation comment, and ``/etc/default/ifplugd`` as a fixed comment header followed by
  ``INTERFACES``, ``HOTPLUG_INTERFACES``, ``ARGS`` and ``SUSPEND_ACTION`` from debconf. Plain dpkg
  ownership would call both ``custom``. So an unowned, undiverted file whose SHA-256 equals the
  postinst output for that path, with the package's default debconf answers for the defaults file,
  is ``unverifiable`` with basis ``maintainer_script_template``. Any other unowned bytes there stay
  ``custom``, with a gap that says the postinst writes the file from debconf answers, because
  ``dpkg-reconfigure`` and a manual edit look the same.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from app import dpkg_provenance, ifplugd_actions, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.ifplugd_provenance.v1'
ACTION = ifplugd_actions.DEFAULT_RUN
ACTION_D = ifplugd_actions.ACTION_D
DEPRECATED_CONF = '/etc/ifplugd/ifplugd.conf'
DEFAULTS = '/etc/default/ifplugd'
UDEV = '/lib/udev/ifplugd.agent'
INIT_SCRIPT = '/etc/init.d/ifplugd'
# The fixed files plus the action.d entries one dpkg-query evidence set can cover.
MAX_FILES = 256
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
TEMPLATE_PACKAGE = 'ifplugd'
TEMPLATE_VERSIONS = ('0.28-19.7',)

_ENTRY_NAME = re.compile(r'[^\x00/]{1,255}')

# What ifplugd 0.28-19.7's postinst ``write_db_conf`` writes.
DEPRECATED_CONF_TEMPLATE = '# this file is deprecated - use /etc/default/ifplugd.\n'
# What its ``write_default`` writes with the package's default debconf answers (templates file:
# empty interface lists, ``-q -f -u0 -d10 -w -I`` and ``stop``). The shell echo drops the inner
# quotes around ``all``.
DEFAULTS_TEMPLATE = (
    '# This file may be changed either manually or by running dpkg-reconfigure.\n'
    '#\n'
    '# N.B.: dpkg-reconfigure deletes everything from this file except for\n'
    '# the assignments to variables INTERFACES, HOTPLUG_INTERFACES, ARGS and\n'
    '# SUSPEND_ACTION.  When run it uses the current values of those variables\n'
    "# as their default values, thus preserving the administrator's changes.\n"
    '#\n'
    '# This file is sourced by both the init script /etc/init.d/ifplugd and\n'
    '# the udev script /lib/udev/ifplugd.agent to give default values.\n'
    '# The init script starts ifplugd for all interfaces listed in\n'
    '# INTERFACES, and the udev script starts ifplugd for all interfaces\n'
    '# listed in HOTPLUG_INTERFACES. The special value all starts one\n'
    '# ifplugd for all interfaces being present.\n'
    'INTERFACES=""\n'
    'HOTPLUG_INTERFACES=""\n'
    'ARGS="-q -f -u0 -d10 -w -I"\n'
    'SUSPEND_ACTION="stop"\n'
)
TEMPLATE_SHA256 = {
    DEPRECATED_CONF: hashlib.sha256(DEPRECATED_CONF_TEMPLATE.encode()).hexdigest(),
    DEFAULTS: hashlib.sha256(DEFAULTS_TEMPLATE.encode()).hexdigest(),
}


def _action_d_name(path: str) -> str | None:
    prefix = ACTION_D + '/'
    if not path.startswith(prefix):
        return None
    name = path[len(prefix):]
    if not _ENTRY_NAME.fullmatch(name) or name in ('.', '..'):
        return None
    return name


def ifplugd_path(path: Any) -> bool:
    """True for the action program, the deprecated config, the defaults file, the init script, udev agent and
    any direct ``/etc/ifplugd/action.d`` entry."""
    if not isinstance(path, str) or len(path) > 4096 or dpkg_provenance.has_control(path):
        return False
    return path in (ACTION, DEPRECATED_CONF, DEFAULTS, INIT_SCRIPT, UDEV) or _action_d_name(path) is not None


def _describe(path: str) -> str:
    return {ACTION: 'action_program', DEPRECATED_CONF: 'deprecated_config', DEFAULTS: 'service_defaults',
            UDEV: 'udev_agent', INIT_SCRIPT: 'init_script'}.get(path, 'action_d_entry')


def _apply_template(record: dict[str, Any], sha256: str) -> None:
    path = record.get('path')
    if path not in TEMPLATE_SHA256 or record.get('provenance') != 'custom' or record.get('basis') != 'no_owning_package':
        return
    if sha256 != TEMPLATE_SHA256[path]:
        record['gaps'].append({
            'code': 'maintainer_script_path',
            'detail': 'The ifplugd postinst writes this file from debconf answers; these bytes are not its '
                      'default output, and dpkg-reconfigure and a manual edit look the same.',
        })
        return
    record['provenance'] = 'unverifiable'
    record['basis'] = 'maintainer_script_template'
    record['generated_by'] = {'package': TEMPLATE_PACKAGE, 'script': 'postinst', 'versions': list(TEMPLATE_VERSIONS)}
    record['gaps'].append({
        'code': 'maintainer_script_template',
        'detail': 'The bytes equal the ifplugd postinst output for this path; the package installed on the '
                  'target is not checked to be the version that writes it.',
    })


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed ifplugd file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's
    own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner. Each record carries
    ``ifplugd_file``: ``action_program``, ``action_d_entry``, ``service_defaults``,
    ``deprecated_config`` or ``init_script``."""
    result = dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=ifplugd_path, label='ifplugd', role_key='ifplugd_file', describe=_describe)
    observed = {item['path']: item['sha256'] for item in files} if result['records'] else {}
    for record in result['records']:
        _apply_template(record, observed.get(record.get('path'), ''))
        # On merged-/usr systems dpkg may index this file under the other
        # spelling. A negative literal lookup cannot establish local origin.
        if record.get('path') == UDEV and record.get('provenance') == 'custom':
            record.update(provenance='unknown', basis='insufficient_evidence')
            gap = {'code': 'udev_alias_unresolved', 'path': UDEV,
                   'detail': 'The helper may be registered under /usr/lib/udev.'}
            record['gaps'].append(gap)
            result['gaps'].append(gap)
            result['complete'] = False
    return result


def _records(provenance: Any, gaps: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], bool]:
    records: dict[str, dict[str, Any]] = {}
    if not (isinstance(provenance, dict) and provenance.get('schema') == SCHEMA
            and isinstance(provenance.get('records'), list)):
        gaps.append({'code': 'malformed_provenance', 'detail': 'No ifplugd provenance result was supplied.'})
        return records, False
    for record in provenance['records']:
        if isinstance(record, dict) and isinstance(record.get('path'), str):
            records.setdefault(record['path'], record)
    return records, provenance.get('complete') is True


def _origin(path: str, records: dict[str, dict[str, Any]]) -> tuple[str, str | None]:
    record = records.get(path)
    provenance_class = record.get('provenance') if record else None
    if provenance_class not in startup_provenance.CLASSES:
        return 'unknown', 'no_provenance_record'
    return provenance_class, record.get('basis')


def program_origins(resolution: Any, provenance: Any) -> dict[str, Any]:
    """Attach file provenance to the root programs an ``ifplugd_actions.resolve()`` result runs.

    Each program yields ``{'path', 'role', 'events', 'file_provenance', 'file_basis'}``. ``role`` is
    ``action_program`` for the daemon's run target and ``action_d_program`` for a ``run-parts``
    program. ``events`` lists ``up`` and/or ``down``. A run target outside ``/etc/ifplugd`` (named
    by ``-r``) is outside this contract: it is ``unknown`` with basis ``outside_contract_scope``.

    ``service_defaults`` is the provenance of ``/etc/default/ifplugd`` when a record exists, since
    that file chose ``ARGS``; it is ``not_observed`` otherwise. ``review`` lists programs, and the
    defaults file, whose class is in ``REVIEW_CLASSES``. The result is ``complete`` only when the
    resolution is covered, the provenance is complete and every program was classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'interface': None,
                              'programs': [], 'service_defaults': None, 'review': [], 'complete': False,
                              'gaps': [], 'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if (not isinstance(resolution, dict) or resolution.get('contract_version') != ifplugd_actions.CONTRACT_VERSION
            or not isinstance(resolution.get('events'), dict)):
        gaps.append({'code': 'malformed_resolution', 'detail': 'The ifplugd resolution is missing or malformed.'})
        return result
    records, provenance_complete = _records(provenance, gaps)
    result['interface'] = resolution.get('interface') if isinstance(resolution.get('interface'), str) else None

    programs: dict[str, dict[str, Any]] = {}

    def add(path: Any, role: str, event: str) -> bool:
        if not isinstance(path, str) or not path.startswith('/'):
            gaps.append({'code': 'malformed_resolution', 'detail': 'A program path is malformed.'})
            return False
        entry = programs.get(path)
        if entry is None:
            entry = {'path': path, 'role': role, 'events': []}
            programs[path] = entry
        if event not in entry['events']:
            entry['events'].append(event)
        return True

    for event in ('up', 'down'):
        invocation = resolution['events'].get(event)
        if invocation is None:
            continue
        argv = invocation.get('argv') if isinstance(invocation, dict) else None
        if not isinstance(argv, list) or not argv:
            gaps.append({'code': 'malformed_resolution', 'detail': f'The {event} action has no argv.'})
            return result
        if not add(argv[0], 'action_program', event):
            return result
        run_parts = invocation.get('run_parts')
        if run_parts is None:
            continue
        listed = run_parts.get('programs') if isinstance(run_parts, dict) else None
        if not isinstance(listed, list):
            gaps.append({'code': 'malformed_resolution', 'detail': f'The {event} run-parts result is malformed.'})
            return result
        for program in listed:
            if not isinstance(program, dict) or not add(program.get('path'), 'action_d_program', event):
                return result

    classified_all = True
    for entry in programs.values():
        if entry['role'] == 'action_program' and entry['path'] != ACTION:
            entry['file_provenance'], entry['file_basis'] = 'unknown', 'outside_contract_scope'
        else:
            entry['file_provenance'], entry['file_basis'] = _origin(entry['path'], records)
        if entry['file_provenance'] == 'unknown':
            classified_all = False
        if entry['file_provenance'] in REVIEW_CLASSES:
            result['review'].append(entry['path'])
        result['programs'].append(entry)
    if not classified_all:
        gaps.append({'code': 'program_file_unclassified',
                     'detail': 'A program that runs has no complete provenance record in this contract.'})

    if DEFAULTS in records:
        provenance_class, basis = _origin(DEFAULTS, records)
        result['service_defaults'] = {'path': DEFAULTS, 'file_provenance': provenance_class, 'file_basis': basis}
        if provenance_class in REVIEW_CLASSES:
            result['review'].append(DEFAULTS)
    else:
        result['service_defaults'] = {'path': DEFAULTS, 'file_provenance': 'not_observed', 'file_basis': None}

    result['complete'] = resolution.get('covered') is True and provenance_complete and classified_all
    return result
