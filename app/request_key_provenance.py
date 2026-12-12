"""Pure package-provenance contract for keyutils request-key files (roadmap F, #1632 increment 5).

``/sbin/request-key`` runs as root and executes the program named by the best-matching rule of
``/etc/request-key.d/*.conf`` and ``/etc/request-key.conf`` (see ``app/request_key_callouts``). This
module classifies where each of those files came from. It takes text that the target's Debian package
database printed and reduces it to ``app/startup_provenance.classify()`` evidence:

- ``dpkg-query -S -- <path>...`` output, its exit status and whether it wrote to stderr. This gives
  each path's owning packages and any ``diversion by <pkg>`` or ``local diversion`` lines.
- ``dpkg-query -W -f '${binary:Package}\\t${Version}\\n${Conffiles}\\n' <owners>...`` output. This gives
  each owner's installed version and the conffile md5 dpkg recorded when it last installed the file.

The module performs no I/O and runs nothing. It never authenticates anything. A matching md5 comes
from the target's own database, which the target could rewrite together with the file. So the best
result is ``unverifiable`` with basis ``package_db_digest_match``; ``verified_default`` needs an
authenticated vendor artifact, which this increment does not supply. A complete query that finds no
owner is ``custom``. Neither class says anything about safety (``safety`` stays ``not_assessed``), and
``authorizes_response`` is always false.

The output formats were checked natively on Ubuntu 24.04 with dpkg 1.22.6, keyutils 1.6.3-3build1,
nfs-common 1:2.6.4-3ubuntu5.1 and cifs-utils 2:7.0-2ubuntu0.6:

- ``keyutils: /etc/request-key.conf``. A directory that several packages ship lists them all:
  ``nfs-common, keyutils, cifs-utils: /etc/request-key.d``.
- An unowned path prints ``dpkg-query: no path found matching pattern <path>`` to stderr and makes
  the exit status 1, even when other paths in the same call match.
- A diverted path adds ``local diversion from: <path>`` or ``diversion by <pkg> from: <path>`` and a
  matching ``to:`` line before the owner line.
- Conffile lines are `` <path> <md5>``, optionally followed by ``obsolete`` and/or
  ``remove-on-upgrade``. The md5 is ``newconffile`` while dpkg has not recorded a digest yet.

The reducers and fail-closed rules are shared with other contracts in ``app/dpkg_provenance``.
Fail-closed rules: output with unexpected lines, a path reported twice, an owner without exactly one
version record, a conffile path that several owners claim, NUL or control characters, or over-limit
input makes the affected paths (or the whole evaluation) ``unknown`` with a gap. A path that is not
one of the files request-key reads is refused. Non-conffile package files are classified only by
ownership, because dpkg's ``md5sums`` files are not part of this evidence.
"""
from __future__ import annotations

import re
from typing import Any

from app import dpkg_provenance, rpm_provenance
from app.dpkg_provenance import MAX_GAPS, MAX_LINES, MAX_OUTPUT, parse_packages, parse_search  # noqa: F401

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.request_key_provenance.v1'
CONFIG = '/etc/request-key.conf'
DROPIN_DIR = '/etc/request-key.d'
MAX_FILES = 65

_DROPIN = re.compile(r'/etc/request-key\.d/[^/\x00]+')


def request_key_path(path: Any) -> bool:
    """True for ``/etc/request-key.conf`` and direct ``/etc/request-key.d`` drop-ins that
    request-key reads: names ending in ``.conf`` that do not start with a dot."""
    if not isinstance(path, str) or len(path) > 4096 or dpkg_provenance.has_control(path):
        return False
    if path == CONFIG:
        return True
    if not _DROPIN.fullmatch(path):
        return False
    name = path.rsplit('/', 1)[1]
    return name.endswith('.conf') and not name.startswith('.')


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed request-key file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files request-key reads (the inventory's own
    digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=request_key_path, label='request-key', role_key='request_key_file',
        describe=lambda path: 'config' if path == CONFIG else 'drop_in')


def evaluate_rpm(files: Any, searches: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed request-key file from RPM evidence (#1632 increment 8).

    ``files``: ``[{'path', 'sha256', 'md5'?}]``. ``searches``: one ``{'path', 'stdout', 'stderr',
    'returncode'}`` per file from ``rpm -qf --qf rpm_provenance.OWNER_FORMAT -- <path>``.
    ``packages``: ``{'stdout', 'stderr', 'returncode'}`` from ``rpm -q --qf
    rpm_provenance.PACKAGE_FORMAT`` for every reported owner, or ``None`` when no path had an owner."""
    return rpm_provenance.evaluate(
        files, searches, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=request_key_path, label='request-key', role_key='request_key_file',
        describe=lambda path: 'config' if path == CONFIG else 'drop_in')
