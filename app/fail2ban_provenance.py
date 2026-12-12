"""Pure package-provenance contract for fail2ban configuration (roadmap F, #1263 increment 4).

``fail2ban-server`` runs as root. ``app/fail2ban_jails`` resolves which jail files it loads, which
jails start, and which filter files and action files each starting jail reads. An ``action.d``
command file supplies shell commands run as root on every ban, and a ``*.py`` action is Python code
loaded into the root server. This module says where each of those files came from, using the shared
Debian package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed ``/etc/fail2ban`` file, plus
  ``dpkg-query -S`` and ``dpkg-query -W ${Conffiles}`` output, and returns one
  ``app/startup_provenance.classify()`` record per file. Each record carries ``fail2ban_file``:
  ``jail``, ``server``, ``paths``, ``action``, ``filter`` or ``other``.
- ``jail_origins`` joins an ``app/fail2ban_jails.assess()`` result with those records. Every loaded
  jail-family file (read for every jail) and every filter, command-action and Python-action file a
  starting jail reads reports its provenance class. A ``custom``, ``modified`` or ``unknown`` file,
  a file with no record, and an ``unverifiable`` file on any basis other than a package-database
  digest match is listed for review with the jails that use it.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable`` with basis
``package_db_digest_match``. ``safety`` stays ``not_assessed`` and ``authorizes_response`` is always
false. Package provenance says nothing about what a file's commands do.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, fail2ban 1.0.2-3ubuntu0.1):

- The stock package installs 166 regular files under ``/etc/fail2ban`` and every one is a conffile
  of ``fail2ban``. ``dpkg-query -S`` reports ``fail2ban: <path>`` for each and exits 0. The package's
  conffile list also names ``/etc/default/fail2ban``, ``/etc/init.d/fail2ban``,
  ``/etc/logrotate.d/fail2ban`` and ``/etc/monit/monitrc.d/fail2ban``, which this contract ignores.
- The package ships no ``jail.local`` and no ``*.local`` file. An administrator's ``jail.local`` or a
  new ``action.d`` file is therefore ``custom``: ``dpkg-query -S`` writes ``no path found matching
  pattern`` to stderr and exits 1.
- An edited conffile keeps the recorded md5, so it is ``modified`` with basis
  ``package_db_digest_differs``.
- ``dpkg-divert --local --rename`` of a filter makes ``dpkg-query -S`` print ``local diversion
  from:``/``to:`` lines before the owner line, for both the diverted path and its ``.distrib``.

``jail_origins`` accepts an assessment whose only blocking gap is ``definitions_not_evaluated``: that
gap is about the command text of filter and action files, which provenance does not need. Any other
blocking gap means the set of loaded files or starting jails is not known, so the result is
incomplete.
"""
from __future__ import annotations

import posixpath
from typing import Any

from app import dpkg_provenance, fail2ban_jails, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.fail2ban_provenance.v1'
BASEDIR = fail2ban_jails.BASEDIR
# The same bound fail2ban_jails applies to the /etc/fail2ban files it reads.
MAX_FILES = fail2ban_jails.MAX_FILES
# Classes whose bytes are not shown to match what the package installed. An ``unverifiable`` file is
# reviewed too, unless its bytes match the digest the target's package database recorded: on a stock
# install every jail reads several such files, and listing them all would hide the custom ones.
REVIEW_CLASSES = ('custom', 'modified', 'unknown')
UNREVIEWED_BASIS = 'package_db_digest_match'
# The assessment gap that concerns filter and action text only, not which files are read.
_PROVENANCE_NEUTRAL_GAPS = frozenset({'definitions_not_evaluated'})
ALL_JAILS = '*'
# fail2ban_jails.assess() emits exactly these per-jail statuses (fail2ban 1.0.2 JailsReader).
JAIL_STATUSES = ('starts', 'not_started', 'config_error')


def fail2ban_path(path: Any) -> bool:
    """True for a normalized absolute path of a file below ``/etc/fail2ban``."""
    if not isinstance(path, str) or len(path) > 4096 or dpkg_provenance.has_control(path):
        return False
    if not path.startswith(BASEDIR + '/') or path.endswith('/') or posixpath.normpath(path) != path:
        return False
    return '..' not in path.split('/')


def _describe(path: str) -> str:
    rel = path[len(BASEDIR) + 1:]
    head, _, tail = rel.partition('/')
    if not tail:
        if rel in ('jail.conf', 'jail.local'):
            return 'jail'
        if rel in ('fail2ban.conf', 'fail2ban.local'):
            return 'server'
        if rel.startswith('paths-'):
            return 'paths'
        return 'other'
    if '/' not in tail:
        if head == 'jail.d':
            return 'jail'
        if head == 'fail2ban.d':
            return 'server'
    if head == 'action.d':
        return 'action'
    if head == 'filter.d':
        return 'filter'
    return 'other'


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed ``/etc/fail2ban`` file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's
    own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=fail2ban_path, label='fail2ban', role_key='fail2ban_file', describe=_describe)


def _result() -> dict[str, Any]:
    return {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'assessment_digest': None,
            'loaded_files': [], 'jails': [], 'review': [], 'complete': False, 'gaps': [],
            'safety': 'not_assessed', 'authorizes_response': False}


def _string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _malformed(result: dict[str, Any], detail: str) -> dict[str, Any]:
    # Replace any gap recorded before the malformed part was reached: nothing else in the result holds.
    result['gaps'][:] = [{'code': 'malformed_assessment', 'detail': detail}]
    result['loaded_files'], result['jails'], result['review'] = [], [], []
    return result


def jail_origins(assessment: Any, provenance: Any) -> dict[str, Any]:
    """Attach the provenance of every file fail2ban reads to a ``fail2ban_jails.assess()`` result.

    ``loaded_files`` gives each loaded jail-family file, in load order, as ``{'path',
    'file_provenance', 'file_basis'}``. ``jails`` has one entry per starting jail: ``{'jail',
    'filter', 'actions'}``. ``filter`` is ``None`` or ``{'name', 'files'}``; each action is ``{'name',
    'kind', 'runs_as', 'files'}``, where a ``python`` action's only file is its ``action.d/*.py``
    module. Every file entry has the same three keys. ``file_provenance`` is ``unknown`` with basis
    ``no_provenance_record`` when the file has no record, for example a ``*.py`` action that the
    inventory never observed.

    ``review`` lists, once each, every file in ``REVIEW_CLASSES`` and every ``unverifiable`` file whose
    basis is not ``UNREVIEWED_BASIS``, as ``{'path', 'file_provenance', 'file_basis', 'used_by'}``. ``used_by`` is ``['*']`` for a loaded jail file (every jail depends on
    it) and otherwise the sorted names of the starting jails that read it. The result is ``complete``
    only when the assessment's only blocking gap is ``definitions_not_evaluated``, the provenance is
    complete, and every attributed file has a class other than ``unknown``."""
    result = _result()
    gaps = result['gaps']
    if (not isinstance(assessment, dict) or assessment.get('contract_version') != fail2ban_jails.CONTRACT_VERSION
            or not _string_list(assessment.get('loaded_files')) or not isinstance(assessment.get('jails'), list)
            or not isinstance(assessment.get('gaps'), list)):
        return _malformed(result, 'The fail2ban assessment has no loaded files, jails or gaps.')
    blocking = set()
    for gap in assessment['gaps']:
        if not isinstance(gap, dict) or not isinstance(gap.get('code'), str):
            return _malformed(result, 'An assessment gap is malformed.')
        if gap.get('blocking') is True:
            blocking.add(gap['code'])
    unresolved = sorted(blocking - _PROVENANCE_NEUTRAL_GAPS)
    assessment_ok = not unresolved
    if unresolved:
        gaps.append({'code': 'assessment_incomplete',
                     'detail': 'The jail assessment has blocking gaps: ' + ', '.join(unresolved) + '.'})
    result['assessment_digest'] = assessment.get('digest') if isinstance(assessment.get('digest'), str) else None

    records: dict[str, dict[str, Any]] = {}
    provenance_complete = False
    if isinstance(provenance, dict) and provenance.get('schema') == SCHEMA and isinstance(provenance.get('records'), list):
        provenance_complete = provenance.get('complete') is True
        for record in provenance['records']:
            if isinstance(record, dict) and isinstance(record.get('path'), str):
                records.setdefault(record['path'], record)
    else:
        gaps.append({'code': 'malformed_provenance', 'detail': 'No fail2ban provenance result was supplied.'})

    classified_all = True
    users: dict[str, set[str]] = {}
    entries: dict[str, dict[str, Any]] = {}

    def origin(path: str, user: str) -> dict[str, Any]:
        nonlocal classified_all
        users.setdefault(path, set()).add(user)
        record = records.get(path)
        provenance_class = record.get('provenance') if record else None
        if provenance_class in startup_provenance.CLASSES:
            entry = {'path': path, 'file_provenance': provenance_class, 'file_basis': record.get('basis')}
        else:
            entry = {'path': path, 'file_provenance': 'unknown', 'file_basis': 'no_provenance_record'}
        if entry['file_provenance'] == 'unknown':
            classified_all = False
        entries.setdefault(path, entry)
        return dict(entry)

    for path in assessment['loaded_files']:
        result['loaded_files'].append(origin(path, ALL_JAILS))
    for jail in assessment['jails']:
        if not isinstance(jail, dict) or not isinstance(jail.get('jail'), str) or not isinstance(jail.get('actions'), list):
            return _malformed(result, 'A jail entry is malformed.')
        status = jail.get('status')
        if status not in JAIL_STATUSES:
            # Only a recognized non-starting status may skip a jail's files; anything else fails closed.
            return _malformed(result, f"Jail {jail['jail']} has an unrecognized status.")
        if status != 'starts':
            continue
        name = jail['jail']
        out: dict[str, Any] = {'jail': name, 'filter': None, 'actions': []}
        flt = jail.get('filter')
        if flt is not None:
            if not isinstance(flt, dict) or not isinstance(flt.get('name'), str) or not _string_list(flt.get('files')):
                return _malformed(result, f'The filter of jail {name} is malformed.')
            out['filter'] = {'name': flt['name'], 'files': [origin(path, name) for path in flt['files']]}
        for action in jail['actions']:
            if not isinstance(action, dict) or not isinstance(action.get('name'), str):
                return _malformed(result, f'An action of jail {name} is malformed.')
            if action.get('kind') == 'python' and isinstance(action.get('path'), str):
                paths = [action['path']]
            elif action.get('kind') == 'command' and _string_list(action.get('files')):
                paths = action['files']
            else:
                return _malformed(result, f'An action of jail {name} is malformed.')
            out['actions'].append({'name': action['name'], 'kind': action['kind'], 'runs_as': action.get('runs_as'),
                                   'files': [origin(path, name) for path in paths]})
        result['jails'].append(out)

    for path in sorted(entries):
        entry = entries[path]
        if entry['file_provenance'] in REVIEW_CLASSES or (
                entry['file_provenance'] == 'unverifiable' and entry['file_basis'] != UNREVIEWED_BASIS):
            used_by = [ALL_JAILS] if ALL_JAILS in users[path] else sorted(users[path])
            result['review'].append({**entry, 'used_by': used_by})
    if not classified_all:
        gaps.append({'code': 'file_unclassified', 'detail': 'A file fail2ban reads has no complete provenance record.'})
    result['complete'] = assessment_ok and provenance_complete and classified_all
    return result
