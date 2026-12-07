"""Pure package-provenance contract for syslog-ng's root commands (roadmap F, #1570 increment 7).

syslog-ng runs ``program()`` sources and destinations, ``hook-commands()`` and ``@module confgen``
generators as root from its configuration (see ``app/syslog_ng_programs``). The service reads its
command-line options from ``/etc/default/syslog-ng`` (and, in the same unit,
``/etc/sysconfig/syslog-ng``), which can name another configuration or account. This module classifies
where each of those files came from, using the shared Debian package-database reducers in
``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed file, plus ``dpkg-query -S``
  and ``dpkg-query -W ${Conffiles}`` output, and returns one ``app/startup_provenance.classify()``
  record per file.
- ``program_origins`` joins an ``app/syslog_ng_programs.resolve()`` result with those records. For
  every command it reports the provenance of the file that defines it (and, for a confgen generator,
  the file whose driver uses it). It reports the provenance of every configuration file the
  resolution read, because a file that defines no command can still route a log path to one or
  ``@define`` a backtick value one expands. It lists running commands, configuration files and
  service environment files in ``custom``, ``modified``, ``unverifiable`` or unclassified files for
  review.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable``. ``safety`` stays
``not_assessed`` and ``authorizes_response`` is always false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, ``syslog-ng-core 4.3.1-2build5`` from noble/universe):

- ``dpkg-query -S`` prints ``syslog-ng-core: <path>`` for ``/etc/syslog-ng/syslog-ng.conf``,
  ``/etc/syslog-ng/python/README.md`` and ``/etc/default/syslog-ng``. A file added to
  ``/etc/syslog-ng/conf.d`` and ``/etc/sysconfig/syslog-ng`` print ``no path found`` and exit 1.
- ``dpkg-query -W`` lists ``/etc/default/syslog-ng``, ``/etc/init.d/syslog-ng``,
  ``/etc/syslog-ng/python/README.md`` and ``/etc/syslog-ng/syslog-ng.conf`` among the
  syslog-ng-core conffiles, with logcheck and logrotate files this contract ignores.
- ``conf.d``, ``patterndb.d`` and ``python`` ship as directories; the package installs no file in
  ``conf.d``. The maintainer scripts only enable and start the service: no file below
  ``/etc/syslog-ng`` or ``/etc/default`` is generated, so no template class is needed and an
  unowned file is ``custom``.
- ``dpkg-divert --local --add /etc/syslog-ng/syslog-ng.conf`` adds ``local diversion from:`` and
  ``to:`` lines before the owner line, which the shared reducer classifies.
- The systemd unit runs ``/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS`` with
  ``EnvironmentFile=-/etc/default/syslog-ng`` and ``EnvironmentFile=-/etc/sysconfig/syslog-ng``.
"""
from __future__ import annotations

import posixpath
from typing import Any

from app import dpkg_provenance, startup_provenance, syslog_ng_programs

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.syslog_ng_provenance.v1'
CONFIG_DIR = '/etc/syslog-ng'
MAIN_CONFIG = syslog_ng_programs.DEFAULT_CONFIG
DEFAULTS = '/etc/default/syslog-ng'
SYSCONFIG = '/etc/sysconfig/syslog-ng'
INIT_SCRIPT = '/etc/init.d/syslog-ng'
ENVIRONMENT_FILES = (DEFAULTS, SYSCONFIG)
# Matches the number of configuration files a resolution reads, plus the service files.
MAX_FILES = 256
MAX_PATH = 4096
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
MAX_COMMANDS = 512


def _config_path(path: str) -> bool:
    if not path.startswith(CONFIG_DIR + '/') or path.endswith('/'):
        return False
    return posixpath.normpath(path) == path and all(0 < len(part) <= 255 for part in path[1:].split('/'))


def syslog_ng_path(path: Any) -> bool:
    """True for a normalized file path below ``/etc/syslog-ng`` and for the service's environment
    files and init script."""
    if not isinstance(path, str) or len(path) > MAX_PATH or dpkg_provenance.has_control(path):
        return False
    return path in (DEFAULTS, SYSCONFIG, INIT_SCRIPT) or _config_path(path)


def _describe(path: str) -> str:
    return {MAIN_CONFIG: 'main_config', DEFAULTS: 'service_defaults', SYSCONFIG: 'service_sysconfig',
            INIT_SCRIPT: 'init_script'}.get(path, 'config_include')


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed syslog-ng file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's
    own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner. Each record carries
    ``syslog_ng_file``: ``main_config``, ``config_include``, ``service_defaults``,
    ``service_sysconfig`` or ``init_script``."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=syslog_ng_path, label='syslog-ng', role_key='syslog_ng_file', describe=_describe)


def _records(provenance: Any, gaps: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], bool]:
    records: dict[str, dict[str, Any]] = {}
    if not (isinstance(provenance, dict) and provenance.get('schema') == SCHEMA
            and isinstance(provenance.get('records'), list)):
        gaps.append({'code': 'malformed_provenance', 'detail': 'No syslog-ng provenance result was supplied.'})
        return records, False
    for record in provenance['records']:
        if isinstance(record, dict) and isinstance(record.get('path'), str):
            records.setdefault(record['path'], record)
    return records, provenance.get('complete') is True


def _origin(path: Any, records: dict[str, dict[str, Any]]) -> tuple[str, str | None]:
    if not isinstance(path, str) or not _config_path(path):
        return 'unknown', 'outside_contract_scope'
    record = records.get(path)
    provenance_class = record.get('provenance') if record else None
    if provenance_class not in startup_provenance.CLASSES:
        return 'unknown', 'no_provenance_record'
    return provenance_class, record.get('basis')


def _review(result: dict[str, Any], item: str) -> None:
    if item not in result['review']:
        result['review'].append(item)


def program_origins(resolution: Any, provenance: Any) -> dict[str, Any]:
    """Attach file provenance to the commands a ``syslog_ng_programs.resolve()`` result lists.

    Each command yields ``{'kind', 'context', 'object', 'driver', 'hook', 'status', 'path', 'line',
    'file_provenance', 'file_basis'}``; a confgen command adds ``used_at`` with the same two fields
    for the file whose driver uses the generator. A file outside ``/etc/syslog-ng`` (the SCL under
    ``/usr/share/syslog-ng/include``) is ``unknown`` with basis ``outside_contract_scope``.

    ``configuration_files`` gives the provenance of every file the resolution read, in reading
    order. ``environment_files`` gives the provenance of ``/etc/default/syslog-ng`` and
    ``/etc/sysconfig/syslog-ng``, or ``not_observed``. ``review`` lists, as ``path:line`` for a
    running command and as a path for a file, everything whose class is in ``REVIEW_CLASSES``.
    The result is ``complete`` only when the resolution is complete, the provenance is complete and
    every running command's files and every configuration file were classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'starts': None,
                              'commands': [], 'configuration_files': [], 'environment_files': [],
                              'review': [], 'complete': False, 'gaps': [],
                              'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if (not isinstance(resolution, dict) or resolution.get('contract_version') != syslog_ng_programs.CONTRACT_VERSION
            or not isinstance(resolution.get('commands'), list) or not isinstance(resolution.get('files'), list)
            or len(resolution['commands']) > MAX_COMMANDS):
        gaps.append({'code': 'malformed_resolution', 'detail': 'The syslog-ng resolution is missing or malformed.'})
        return result
    records, provenance_complete = _records(provenance, gaps)
    result['starts'] = resolution.get('starts') is True
    classified_all = True

    for item in resolution['files']:
        path = item.get('path') if isinstance(item, dict) else None
        if not isinstance(path, str):
            gaps.append({'code': 'malformed_resolution', 'detail': 'A configuration file entry is malformed.'})
            return result
        provenance_class, basis = _origin(path, records)
        result['configuration_files'].append({'path': path, 'status': item.get('status'),
                                              'file_provenance': provenance_class, 'file_basis': basis})
        if provenance_class == 'unknown':
            classified_all = False
        if provenance_class in REVIEW_CLASSES:
            _review(result, path)

    for command in resolution['commands']:
        if not isinstance(command, dict) or not isinstance(command.get('path'), str) \
                or not isinstance(command.get('line'), int):
            gaps.append({'code': 'malformed_resolution', 'detail': 'A command entry is malformed.'})
            return result
        entry = {key: command.get(key) for key in ('kind', 'context', 'object', 'driver', 'hook', 'status',
                                                   'path', 'line')}
        entry['file_provenance'], entry['file_basis'] = _origin(command['path'], records)
        classes = [entry['file_provenance']]
        used_at = command.get('used_at')
        if command.get('kind') == 'confgen':
            if not isinstance(used_at, dict) or not isinstance(used_at.get('path'), str):
                gaps.append({'code': 'malformed_resolution', 'detail': 'A confgen command has no use site.'})
                return result
            provenance_class, basis = _origin(used_at['path'], records)
            entry['used_at'] = {'path': used_at['path'], 'line': used_at.get('line'),
                                'file_provenance': provenance_class, 'file_basis': basis}
            classes.append(provenance_class)
        if command.get('status') == 'runs':
            if 'unknown' in classes:
                classified_all = False
            if any(item in REVIEW_CLASSES for item in classes):
                _review(result, f"{command['path']}:{command['line']}")
        result['commands'].append(entry)
    if not classified_all:
        gaps.append({'code': 'file_unclassified',
                     'detail': 'A configuration file or running command has no complete provenance record in this contract.'})

    for path in ENVIRONMENT_FILES:
        record = records.get(path)
        if record is None:
            result['environment_files'].append({'path': path, 'file_provenance': 'not_observed', 'file_basis': None})
            continue
        provenance_class = record.get('provenance')
        if provenance_class not in startup_provenance.CLASSES:
            provenance_class, basis = 'unknown', 'no_provenance_record'
        else:
            basis = record.get('basis')
        result['environment_files'].append({'path': path, 'file_provenance': provenance_class, 'file_basis': basis})
        if provenance_class in REVIEW_CLASSES:
            _review(result, path)

    result['complete'] = resolution.get('complete') is True and provenance_complete and classified_all
    return result
