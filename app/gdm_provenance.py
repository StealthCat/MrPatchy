"""Pure package-provenance contract for GDM's root login scripts (roadmap F, #1405 increment 4).

GDM runs the ``Init``, ``PostLogin``, ``PreSession`` and ``PostSession`` scripts below its
configuration directory as root (see ``app/gdm_scripts``). A ``PostLogin`` or ``PreSession`` failure
aborts the login. This module reports where each of those files came from, using the shared Debian
package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed file, plus ``dpkg-query -S``
  and ``dpkg-query -W ${Conffiles}`` output. It returns one ``app/startup_provenance.classify()``
  record per file, with the observed SHA-256 kept on the record as ``observed_sha256``.
- ``script_origins`` joins an ``app/gdm_scripts.evaluate()`` result with those records. For each
  script GDM can run, it gives the phase, the selector, whether a failure aborts the login, and that
  file's provenance class. It lists scripts in ``custom``, ``modified``, ``unverifiable`` or
  unclassified files for review. It also reports the provenance of ``custom.conf``, the daemon
  configuration that decides whether GDM uses Wayland or XDMCP and so which displays exist.

Scope: Debian and Ubuntu only, where ``GDMCONFDIR`` is ``/etc/gdm3`` and dpkg is the package
database. An evaluation of any other configuration directory (``/etc/gdm`` upstream and on Fedora) is
outside this contract: its scripts are ``unknown`` with basis ``outside_contract_scope``. The
Ubuntu-only ``Prime`` and ``PrimeOff`` hooks, ``Xsession`` and the PAM stacks are not GDM login-phase
scripts and are refused here.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable``. ``safety`` stays
``not_assessed`` and ``authorizes_response`` is always false.

Package evidence (Ubuntu 24.04 ``gdm3`` 46.0-2ubuntu1 amd64, from
``archive.ubuntu.com/ubuntu/pool/main/g/gdm3/gdm3_46.0-2ubuntu1_amd64.deb``, SHA-256
``90484573f660e074e4dfc717a2123d4a0df29cc50bda473a14c60c9a27627faa``, equal to its record in the
noble ``main/binary-amd64/Packages.xz`` index; the InRelease signature was not checked):

- Control ``conffiles`` lists ``/etc/gdm3/Init/Default``, ``/etc/gdm3/PostLogin/Default.sample``,
  ``/etc/gdm3/PreSession/Default``, ``/etc/gdm3/PostSession/Default`` and
  ``/etc/gdm3/custom.conf``, each a regular file. The four scripts have mode 0755. ``custom.conf``
  has mode 0644.
- Control ``md5sums`` omits every conffile, so dpkg's only recorded digest for them is the
  ``${Conffiles}`` md5. That is what this contract compares.
- The package ships ``PostLogin/Default.sample``, not ``PostLogin/Default``. GDM never selects the
  sample as a default. It runs only for a remote XDMCP host literally named ``Default.sample``, and
  ``app/gdm_scripts`` reports it that way. A ``PostLogin/Default`` on Ubuntu is therefore never a
  package file. A complete search finds no owner, and the file is ``custom``.
"""
from __future__ import annotations

import re
from typing import Any

from app import dpkg_provenance, gdm_scripts, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.gdm_provenance.v1'
CONFDIR = '/etc/gdm3'
DAEMON_CONFIG = CONFDIR + '/custom.conf'
PACKAGE = 'gdm3'
PACKAGE_VERSIONS = ('46.0-2ubuntu1',)
# The configuration file plus the phase entries one dpkg-query evidence set can cover.
MAX_FILES = 256
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')

_ENTRY_NAME = re.compile(r'[^\x00/]{1,255}')


def _phase_entry(path: str) -> tuple[str, str | None] | None:
    """``(phase, name)`` for ``/etc/gdm3/<Phase>`` (name None) or ``/etc/gdm3/<Phase>/<name>``."""
    prefix = CONFDIR + '/'
    if not path.startswith(prefix):
        return None
    phase, sep, name = path[len(prefix):].partition('/')
    if phase not in gdm_scripts.PHASES:
        return None
    if not sep:
        return phase, None
    if not _ENTRY_NAME.fullmatch(name) or name in ('.', '..'):
        return None
    return phase, name


def gdm_path(path: Any) -> bool:
    """True for ``/etc/gdm3/custom.conf``, a phase path such as ``/etc/gdm3/PreSession`` (which GDM
    runs when it is a file), and any direct entry of a phase directory."""
    if not isinstance(path, str) or len(path) > gdm_scripts.MAX_PATH or dpkg_provenance.has_control(path):
        return False
    return path == DAEMON_CONFIG or _phase_entry(path) is not None


def _describe(path: str) -> str:
    if path == DAEMON_CONFIG:
        return 'daemon_config'
    entry = _phase_entry(path)
    return 'phase_path' if entry is not None and entry[1] is None else 'phase_script'


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed GDM file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's
    own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner. Each record carries
    ``gdm_file`` (``daemon_config``, ``phase_path`` or ``phase_script``) and ``observed_sha256``."""
    result = dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=gdm_path, label='GDM', role_key='gdm_file', describe=_describe)
    observed = {item['path']: item['sha256'] for item in files} if result['records'] else {}
    for record in result['records']:
        record['observed_sha256'] = observed.get(record.get('path'))
    return result


def _valid_record(record: Any) -> bool:
    """A record this module's ``evaluate`` could have produced: a contract path, a known class and the
    observed SHA-256 the class was computed for."""
    return (isinstance(record, dict) and gdm_path(record.get('path'))
            and record.get('provenance') in startup_provenance.CLASSES
            and isinstance(record.get('observed_sha256'), str))


def _records(provenance: Any, gaps: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], bool]:
    """Index the provenance records by path. Any malformed or duplicate record discards them all, so a
    caller's broken result can never stand in for a complete one."""
    records: dict[str, dict[str, Any]] = {}
    if not (isinstance(provenance, dict) and provenance.get('schema') == SCHEMA
            and provenance.get('contract_version') == CONTRACT_VERSION
            and isinstance(provenance.get('records'), list)):
        gaps.append({'code': 'malformed_provenance', 'detail': 'No GDM provenance result was supplied.'})
        return records, False
    for record in provenance['records']:
        if not _valid_record(record):
            gaps.append({'code': 'malformed_provenance', 'detail': 'A provenance record is malformed.'})
            return {}, False
        if record['path'] in records:
            gaps.append({'code': 'malformed_provenance', 'detail': 'A file has two provenance records.',
                         'path': record['path']})
            return {}, False
        records[record['path']] = record
    return records, provenance.get('complete') is True


def _origin(path: str, sha256: Any, records: dict[str, dict[str, Any]]) -> tuple[str, str | None]:
    record = records.get(path)
    provenance_class = record.get('provenance') if record else None
    if provenance_class not in startup_provenance.CLASSES:
        return 'unknown', 'no_provenance_record'
    # The provenance and the script selection must describe the same bytes.
    if not isinstance(sha256, str) or record.get('observed_sha256') != sha256:
        return 'unknown', 'observation_digest_mismatch'
    return provenance_class, record.get('basis')


def script_origins(scripts: Any, provenance: Any) -> dict[str, Any]:
    """Attach file provenance to the root scripts a ``gdm_scripts.evaluate()`` result says GDM runs.

    Each script yields ``{'phase', 'path', 'selector', 'name', 'runs_for', 'applies_to',
    'failure_aborts_login', 'sha256', 'file_provenance', 'file_basis'}``. ``applies_to`` is the phase's
    display applicability from ``gdm_scripts`` (``Init`` runs for legacy Xorg displays only). A script whose selection digest differs from the
    digest its provenance record was computed from is ``unknown`` with basis
    ``observation_digest_mismatch``, because the two observations saw different bytes.

    ``daemon_config`` is the provenance of ``/etc/gdm3/custom.conf`` when a record exists and
    ``not_observed`` otherwise. ``review`` lists the scripts, and ``custom.conf``, whose class is in
    ``REVIEW_CLASSES``. The result is ``complete`` only when the script evaluation is complete, the
    configuration directory is ``/etc/gdm3``, the provenance is complete and every script was
    classified from matching bytes. An evaluation that does not report each of the four phases exactly
    once, and a provenance result with any malformed or duplicate record, are never complete. A phase
    with no scripts is valid."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'confdir': None,
                              'scripts': [], 'daemon_config': None, 'review': [], 'complete': False,
                              'gaps': [], 'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if (not isinstance(scripts, dict) or scripts.get('contract_version') != gdm_scripts.CONTRACT_VERSION
            or not isinstance(scripts.get('phases'), list) or not isinstance(scripts.get('confdir'), str)):
        gaps.append({'code': 'malformed_scripts', 'detail': 'The GDM script evaluation is missing or malformed.'})
        return result
    phases = scripts['phases']
    names = [phase.get('phase') if isinstance(phase, dict) else None for phase in phases]
    if sorted(names, key=str) != sorted(gdm_scripts.PHASES):
        # Every login phase must be reported exactly once. A missing phase would hide its scripts.
        gaps.append({'code': 'malformed_scripts',
                     'detail': 'The GDM script evaluation does not report each login phase exactly once.'})
        return result
    records, provenance_complete = _records(provenance, gaps)
    confdir = scripts['confdir']
    result['confdir'] = confdir
    in_scope = confdir == CONFDIR
    if not in_scope:
        gaps.append({'code': 'confdir_outside_contract_scope',
                     'detail': f'Only the Debian and Ubuntu configuration directory {CONFDIR} is covered.',
                     'confdir': confdir})

    classified_all = True
    for phase in phases:
        listed = phase.get('scripts') if isinstance(phase, dict) else None
        if not isinstance(listed, list) or phase.get('phase') not in gdm_scripts.PHASES:
            gaps.append({'code': 'malformed_scripts', 'detail': 'A phase of the GDM script evaluation is malformed.'})
            return result
        for script in listed:
            path = script.get('path') if isinstance(script, dict) else None
            if not isinstance(path, str) or not path.startswith('/'):
                gaps.append({'code': 'malformed_scripts', 'detail': 'A script path is malformed.'})
                return result
            entry = {'phase': phase['phase'], 'path': path, 'selector': script.get('selector'),
                     'name': script.get('name'), 'runs_for': script.get('runs_for'),
                     'applies_to': phase.get('applies_to'),
                     'failure_aborts_login': phase.get('failure_aborts_login') is True,
                     'sha256': script.get('sha256')}
            if not in_scope or not gdm_path(path) or path == DAEMON_CONFIG:
                entry['file_provenance'], entry['file_basis'] = 'unknown', 'outside_contract_scope'
            else:
                entry['file_provenance'], entry['file_basis'] = _origin(path, script.get('sha256'), records)
            if entry['file_provenance'] == 'unknown':
                classified_all = False
            if entry['file_provenance'] in REVIEW_CLASSES:
                result['review'].append(path)
            result['scripts'].append(entry)
    if not classified_all:
        gaps.append({'code': 'script_file_unclassified',
                     'detail': 'A script GDM can run has no matching provenance record in this contract.'})

    record = records.get(DAEMON_CONFIG)
    if record is not None and record.get('provenance') in startup_provenance.CLASSES:
        result['daemon_config'] = {'path': DAEMON_CONFIG, 'file_provenance': record['provenance'],
                                   'file_basis': record.get('basis')}
        if record['provenance'] in REVIEW_CLASSES:
            result['review'].append(DAEMON_CONFIG)
    else:
        result['daemon_config'] = {'path': DAEMON_CONFIG, 'file_provenance': 'not_observed', 'file_basis': None}

    result['complete'] = (scripts.get('complete') is True and in_scope and provenance_complete
                          and classified_all)
    return result
