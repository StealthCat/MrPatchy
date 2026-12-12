"""Pure package-provenance contract for lighttpd configuration files (roadmap F, #1603 increment 6).

lighttpd runs ``include_shell`` commands while it parses its configuration (as root), and it starts piped
loggers and FastCGI/SCGI ``bin-path`` backends at daemon start (see ``app/lighttpd_commands``). This module
classifies where each ``/etc/lighttpd`` configuration file those commands come from was installed from. It
uses the shared Debian package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each reduced ``/etc/lighttpd/**/*.conf`` file,
  plus ``dpkg-query -S`` and ``dpkg-query -W ${Conffiles}`` output. It returns one
  ``app/startup_provenance.classify()`` record per file.
- ``command_origins`` joins the commands of an ``app/lighttpd_commands.evaluate()`` result with those
  records. It says, for every command, which file defines it (following a ``conf-enabled`` symlink to the
  file it names) and that file's provenance class. A command defined in a ``custom``, ``modified``,
  ``unverifiable`` or unclassified file is listed for review.

The module performs no I/O and runs nothing. It never authenticates anything. A matching md5 comes from
the target's own database, so the best class is ``unverifiable`` with basis ``package_db_digest_match``.
``safety`` stays ``not_assessed`` and ``authorizes_response`` is always false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, lighttpd 1.4.74-1ubuntu3 with lighttpd-mod-deflate and
lighttpd-mod-openssl):

- ``dpkg-query -S`` names ``lighttpd`` as the owner of ``/etc/lighttpd/lighttpd.conf`` and of 22 of the 24
  ``conf-available/*.conf`` files. ``10-ssl.conf`` belongs to ``lighttpd-mod-openssl`` and
  ``20-deflate.conf`` to ``lighttpd-mod-deflate``. An administrator's ``conf-available/99-custom.conf``
  prints ``dpkg-query: no path found matching pattern ...`` to stderr, and the exit status is 1.
- ``dpkg-query -W`` lists every one of those files as a conffile of its owner, with its md5. The
  ``conf-enabled`` entries are symlinks that ``lighty-enable-mod`` or the package scripts create. They are
  not package files, and they are not classified here; a command reached through one is attributed to the
  file it names.

Files outside ``/etc/lighttpd`` (such as the ``/usr/share/lighttpd`` helper scripts), RPM provenance, and the
programs the commands run are not classified here.
"""
from __future__ import annotations

import posixpath
from typing import Any

from app import dpkg_provenance, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.lighttpd_provenance.v1'
ROOT = '/etc/lighttpd'
MAIN = ROOT + '/lighttpd.conf'
# Stock Debian ships 25 files; this leaves room for local drop-ins while bounding the dpkg-query argv.
MAX_FILES = 128
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
_ROLES = {'conf-available': 'conf_available', 'conf-enabled': 'conf_enabled', 'conf.d': 'conf_d'}


def lighttpd_path(path: Any) -> bool:
    """True for a canonical ``/etc/lighttpd/**/*.conf`` path, the files agents reduce for lighttpd."""
    if not isinstance(path, str) or len(path) > 4096 or dpkg_provenance.has_control(path):
        return False
    if not path.startswith(ROOT + '/') or not path.endswith('.conf') or posixpath.normpath(path) != path:
        return False
    return not path.endswith('/.conf')


def _describe(path: str) -> str:
    if path == MAIN:
        return 'main'
    parts = path[len(ROOT) + 1:].split('/')
    return _ROLES.get(parts[0], 'other') if len(parts) > 1 else 'other'


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed lighttpd configuration file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the reduced ``/etc/lighttpd`` files (the inventory's own
    digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W`` for every
    owner that search reported, or ``None`` when no path had an owner. Each record carries
    ``lighttpd_file``: ``main``, ``conf_available``, ``conf_enabled``, ``conf_d`` or ``other``."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=lighttpd_path, label='lighttpd configuration', role_key='lighttpd_file', describe=_describe)


def command_origins(commands: Any, provenance: Any, links: Any = None) -> dict[str, Any]:
    """Attach the provenance of each command's defining file to ``app/lighttpd_commands`` commands.

    ``commands`` is the ``commands`` list of an evaluation; each has ``source`` and ``line``. ``links`` maps a
    symlink path the evaluation read through (Debian's ``conf-enabled``) to the regular file it names. Every
    command yields ``{'index', 'kind', 'source', 'line', 'defined_in', 'file_provenance', 'file_basis'}``.
    ``defined_in`` is the regular file the command's text comes from. ``file_provenance`` is ``unknown`` when
    that file has no provenance record.

    ``review`` lists the indexes of commands defined in a file whose class is in ``REVIEW_CLASSES``. The
    result is ``complete`` only when the provenance is complete and every defining file was classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'commands': [],
                              'review': [], 'complete': False, 'gaps': [],
                              'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if not isinstance(commands, list):
        gaps.append({'code': 'malformed_commands', 'detail': 'The lighttpd evaluation has no commands list.'})
        return result
    links = links if isinstance(links, dict) else {}
    records: dict[str, dict[str, Any]] = {}
    provenance_complete = False
    if isinstance(provenance, dict) and provenance.get('schema') == SCHEMA and isinstance(provenance.get('records'), list):
        provenance_complete = provenance.get('complete') is True
        for record in provenance['records']:
            if isinstance(record, dict) and isinstance(record.get('path'), str):
                records.setdefault(record['path'], record)
    else:
        gaps.append({'code': 'malformed_provenance', 'detail': 'No lighttpd provenance result was supplied.'})
    classified_all = True
    for index, command in enumerate(commands):
        if not isinstance(command, dict) or not isinstance(command.get('source'), str):
            gaps.append({'code': 'malformed_commands', 'detail': 'A command has no source file.'})
            return result
        source = command['source']
        defined_in = links.get(source, source)
        record = records.get(defined_in)
        provenance_class = record.get('provenance') if record else None
        origin: dict[str, Any] = {'index': index, 'kind': command.get('kind'), 'source': source,
                                  'line': command.get('line'), 'defined_in': defined_in}
        if provenance_class not in startup_provenance.CLASSES:
            classified_all = False
            origin['file_provenance'] = 'unknown'
            origin['file_basis'] = 'no_provenance_record'
        else:
            origin['file_provenance'] = provenance_class
            origin['file_basis'] = record.get('basis')
            if provenance_class == 'unknown':
                classified_all = False
        if origin['file_provenance'] in REVIEW_CLASSES:
            result['review'].append(index)
        result['commands'].append(origin)
    if not classified_all:
        gaps.append({'code': 'command_file_unclassified',
                     'detail': 'A file that defines a command has no complete provenance record.'})
    result['complete'] = provenance_complete and classified_all
    return result
