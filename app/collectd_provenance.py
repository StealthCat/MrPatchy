"""Pure package-provenance contract for collectd's exec-plugin programs (roadmap F, #1551 increment 5).

collectd's ``exec`` plugin starts the ``Exec`` and ``NotificationExec`` programs that
``/etc/collectd/collectd.conf`` and the files it includes name (see ``app/collectd_exec``). The
sysvinit script ``/etc/init.d/collectd`` sources ``/etc/default/collectd`` after it sets
``CONFIGFILE``, so under sysvinit that file can point ``-C`` at another configuration. This module
classifies where each of those files came from on Debian-family hosts, using the shared Debian
package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed file, plus ``dpkg-query -S``
  and ``dpkg-query -W ${Conffiles}`` output, and returns one ``app/startup_provenance.classify()``
  record per file.
- ``program_origins`` joins an ``app/collectd_exec.evaluate()`` result with those records. Every
  program reports the provenance of the file that defines it. Every configuration file the
  evaluation read is reported too, because a file that defines no program can still ``LoadPlugin
  exec``, set ``AutoLoadPlugin`` or relocate ``PluginDir``. Programs that may start, parsed
  configuration files and the sysvinit service files in ``custom``, ``modified``, ``unverifiable``
  or unclassified files are listed for review.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable`` with basis
``package_db_digest_match``. ``safety`` stays ``not_assessed`` and ``authorizes_response`` is always
false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, ``collectd 5.12.0-17.1build2`` and ``collectd-core
5.12.0-17.1build2`` from noble/universe):

- ``dpkg-query -S`` prints ``collectd: <path>`` for ``/etc/collectd/collectd.conf``,
  ``/etc/collectd/collectd.conf.d/filters.conf`` and ``.../thresholds.conf``, and
  ``collectd-core: <path>`` for ``/etc/collectd/collection.conf`` and ``/etc/default/collectd``. A file
  added to ``/etc/collectd/collectd.conf.d``, ``/etc/collectd.conf`` and ``/etc/collectd.d/*`` print
  ``no path found`` and exit 1.
- ``dpkg-query -W`` lists those five files and ``/etc/init.d/collectd`` as conffiles of the two
  packages. Appending an ``<Plugin exec>`` block to ``collectd.conf`` keeps the recorded md5, so the
  file is ``modified`` with basis ``package_db_digest_differs``.
- The stock ``collectd.conf`` ends with ``<Include "/etc/collectd/collectd.conf.d"> Filter "*.conf"``.
  The maintainer scripts only register and start the service: no file below ``/etc/collectd`` or
  ``/etc/default`` is generated, so no template class is needed and an unowned file is ``custom``.
- ``dpkg-divert --local --no-rename --add`` on a drop-in adds ``local diversion from:`` and ``to:``
  lines before the owner line, which the shared reducer classifies.
- ``collectd.service`` runs ``/usr/sbin/collectd`` with ``EnvironmentFile=-/etc/default/collectd`` but
  passes no variable from it, so under systemd the defaults file cannot change the configuration.

RPM-family hosts (``/etc/collectd.conf`` and ``/etc/collectd.d``) are outside this contract: their
package database is not dpkg. A file outside ``/etc/collectd`` is ``unknown`` with basis
``outside_contract_scope``.
"""
from __future__ import annotations

import posixpath
from typing import Any

from app import collectd_exec, dpkg_provenance, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.collectd_provenance.v1'
CONFIG_DIR = '/etc/collectd'
MAIN_CONFIG = collectd_exec.DEFAULT_CONFIG
DEFAULTS = '/etc/default/collectd'
INIT_SCRIPT = '/etc/init.d/collectd'
SERVICE_FILES = (DEFAULTS, INIT_SCRIPT)
# The files one evaluation can read, plus the two service files.
MAX_FILES = collectd_exec.MAX_FILES + len(SERVICE_FILES)
MAX_PATH = 4096
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
# Statuses of files whose items collectd keeps (an included file that fails to parse is skipped).
LOADED_STATUSES = ('parsed',)


def _config_path(path: str) -> bool:
    if not path.startswith(CONFIG_DIR + '/') or path.endswith('/'):
        return False
    return posixpath.normpath(path) == path and all(0 < len(part) <= 255 for part in path[1:].split('/'))


def collectd_path(path: Any) -> bool:
    """True for a normalized file path below ``/etc/collectd`` and for the sysvinit service files."""
    if not isinstance(path, str) or len(path) > MAX_PATH or dpkg_provenance.has_control(path):
        return False
    return path in SERVICE_FILES or _config_path(path)


def _describe(path: str) -> str:
    return {MAIN_CONFIG: 'main_config', DEFAULTS: 'service_defaults', INIT_SCRIPT: 'init_script'}.get(
        path, 'config_include')


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed collectd file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's
    own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner. Each record carries
    ``collectd_file``: ``main_config``, ``config_include``, ``service_defaults`` or ``init_script``."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=collectd_path, label='collectd', role_key='collectd_file', describe=_describe)


def _records(provenance: Any, gaps: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], bool]:
    records: dict[str, dict[str, Any]] = {}
    if not (isinstance(provenance, dict) and provenance.get('schema') == SCHEMA
            and isinstance(provenance.get('records'), list)):
        gaps.append({'code': 'malformed_provenance', 'detail': 'No collectd provenance result was supplied.'})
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


def _malformed(result: dict[str, Any], detail: str) -> dict[str, Any]:
    result['gaps'].append({'code': 'malformed_evaluation', 'detail': detail})
    return result


def program_origins(evaluation: Any, provenance: Any) -> dict[str, Any]:
    """Attach file provenance to the programs a ``collectd_exec.evaluate()`` result lists.

    Each program yields ``{'kind', 'file', 'line', 'option', 'user', 'group', 'executable', 'starts',
    'refused', 'file_provenance', 'file_basis'}``. ``starts`` is copied as is: ``None`` means the
    accounts were not assessed, so the program may start.

    ``configuration_files`` gives the provenance of every file the evaluation read, in reading order,
    with its status. ``service_files`` gives the provenance of ``/etc/default/collectd`` and
    ``/etc/init.d/collectd``, or ``not_observed``; both matter only when collectd is started by the
    sysvinit script. ``review`` lists, as ``path:line`` for a program that may start and as a path for
    a parsed configuration file or a service file, everything whose class is in ``REVIEW_CLASSES``.
    The result is ``complete`` only when the evaluation is complete, the provenance is complete and
    every parsed configuration file and every program that may start was classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION,
                              'config_accepted': None, 'programs': [], 'configuration_files': [],
                              'service_files': [], 'review': [], 'complete': False, 'gaps': [],
                              'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if (not isinstance(evaluation, dict) or evaluation.get('contract') != 'collectd_exec'
            or evaluation.get('contract_version') != collectd_exec.CONTRACT_VERSION
            or not isinstance(evaluation.get('programs'), list) or not isinstance(evaluation.get('files'), list)
            or len(evaluation['programs']) > collectd_exec.MAX_PROGRAMS):
        return _malformed(result, 'The collectd exec evaluation is missing or malformed.')
    records, provenance_complete = _records(provenance, gaps)
    accepted = evaluation.get('config_accepted')
    result['config_accepted'] = accepted if isinstance(accepted, bool) else None
    classified_all = True

    for item in evaluation['files']:
        path = item.get('path') if isinstance(item, dict) else None
        if not isinstance(path, str):
            return _malformed(result, 'A configuration file entry is malformed.')
        provenance_class, basis = _origin(path, records)
        status = item.get('status')
        result['configuration_files'].append({'path': path, 'status': status,
                                              'file_provenance': provenance_class, 'file_basis': basis})
        if status in LOADED_STATUSES:
            if provenance_class == 'unknown':
                classified_all = False
            if provenance_class in REVIEW_CLASSES:
                _review(result, path)

    for program in evaluation['programs']:
        if (not isinstance(program, dict) or not isinstance(program.get('file'), str)
                or not isinstance(program.get('line'), int) or isinstance(program.get('line'), bool)):
            return _malformed(result, 'A program entry is malformed.')
        entry = {key: program.get(key) for key in ('kind', 'file', 'line', 'option', 'user', 'group',
                                                   'executable', 'starts', 'refused')}
        entry['file_provenance'], entry['file_basis'] = _origin(program['file'], records)
        if program.get('starts') is not False:
            if entry['file_provenance'] == 'unknown':
                classified_all = False
            if entry['file_provenance'] in REVIEW_CLASSES:
                _review(result, f"{program['file']}:{program['line']}")
        result['programs'].append(entry)
    if not classified_all:
        gaps.append({'code': 'file_unclassified',
                     'detail': 'A parsed configuration file or a program that may start has no complete provenance record in this contract.'})

    for path in SERVICE_FILES:
        record = records.get(path)
        if record is None:
            result['service_files'].append({'path': path, 'file_provenance': 'not_observed', 'file_basis': None,
                                            'applies_to': 'sysvinit'})
            continue
        provenance_class = record.get('provenance')
        if provenance_class not in startup_provenance.CLASSES:
            provenance_class, basis = 'unknown', 'no_provenance_record'
        else:
            basis = record.get('basis')
        result['service_files'].append({'path': path, 'file_provenance': provenance_class, 'file_basis': basis,
                                        'applies_to': 'sysvinit'})
        if provenance_class in REVIEW_CLASSES:
            _review(result, path)

    result['complete'] = evaluation.get('complete') is True and provenance_complete and classified_all
    return result
