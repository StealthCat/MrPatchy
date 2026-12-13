"""Shared fail-closed reducers for Debian package-database provenance evidence (roadmap F).

Several startup-scope contracts classify where a configuration file came from using text the target's
own dpkg database printed (``app/request_key_provenance`` for #1632, ``app/lvm_provenance`` for #1599,
``app/fail2ban_provenance`` for #1263,
``app/exim_provenance`` for #1887).
This module holds the reducers they share so every contract applies one parser and one set of
fail-closed rules:

- ``parse_search`` reduces ``dpkg-query -S -- <path>...`` output, its exit status and stderr to each
  path's owning packages and whether a ``diversion by <pkg>`` or ``local diversion`` applies.
- ``parse_packages`` reduces ``dpkg-query -W -f '${binary:Package}\\t${Version}\\n${Conffiles}\\n'``
  output to each owner's installed version and the conffile md5 dpkg recorded when it last installed
  the file.
- ``evaluate`` turns those, plus the inventory's own digests of each observed file, into
  ``app/startup_provenance.classify()`` records.

The module performs no I/O and runs nothing. It never authenticates anything. A matching md5 comes
from the target's own database, which the target could rewrite together with the file. So the best
result is ``unverifiable`` with basis ``package_db_digest_match``; ``verified_default`` needs an
authenticated vendor artifact from controller-maintained pins. A complete query that finds no
owner is ``custom``. Neither class says anything about safety (``safety`` stays ``not_assessed``), and
``authorizes_response`` is always false.

The output formats were checked natively on Ubuntu 24.04 with dpkg 1.22.6:

- ``<pkg>: <path>``. A path that several packages ship lists them all, comma separated.
- An unowned path prints ``dpkg-query: no path found matching pattern <path>`` to stderr and makes
  the exit status 1, even when other paths in the same call match.
- A diverted path adds ``local diversion from: <path>`` or ``diversion by <pkg> from: <path>`` and a
  matching ``to:`` line before the owner line.
- Conffile lines are `` <path> <md5>``, optionally followed by ``obsolete`` and/or
  ``remove-on-upgrade``. The md5 is ``newconffile`` while dpkg has not recorded a digest yet.

Fail-closed rules: output with unexpected lines, a path reported twice, an owner without exactly one
version record, a conffile path that several owners claim, NUL or control characters, or over-limit
input makes the affected paths (or the whole evaluation) ``unknown`` with a gap. A path the calling
contract does not accept is refused. Non-conffile package files are classified only by ownership,
because dpkg's ``md5sums`` files are not part of this evidence.
"""
from __future__ import annotations

import re
from typing import Any, Callable

from app import startup_provenance

MAX_OUTPUT = 256 * 1024
MAX_LINES = 4096
MAX_GAPS = 64

_HEX64 = re.compile(r'[0-9a-f]{64}')
_HEX32 = re.compile(r'[0-9a-f]{32}')
# The same package and version grammar startup_provenance accepts. An architecture-qualified binary
# package (``lvm2:amd64``) is reduced to its name for matching.
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?')
_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9+.~:_-]*')
# Code points that never belong in a path or in dpkg-query report text: C0 controls, DEL, C1 controls
# and the Unicode line/paragraph separators. Tab and LF are report separators, so _lines() allows
# them in report text, but no individual path may contain them.
_REPORT_SEPARATORS = frozenset('\t\n')


def _is_control(char: str) -> bool:
    code = ord(char)
    return code <= 0x1F or 0x7F <= code <= 0x9F or code in (0x2028, 0x2029)


def has_control(text: str, allowed: frozenset[str] = frozenset()) -> bool:
    return any(_is_control(char) and char not in allowed for char in text)


_NO_PATH = 'dpkg-query: no path found matching pattern '
_CONFFILE_FLAGS = frozenset({'obsolete', 'remove-on-upgrade'})


def _gap(gaps: list[dict[str, Any]], code: str, detail: str, path: str | None = None) -> None:
    if len(gaps) >= MAX_GAPS:
        if gaps[-1]['code'] != 'gaps_truncated':
            gaps.append({'code': 'gaps_truncated', 'detail': 'Further gaps were not recorded.'})
        return
    item: dict[str, Any] = {'code': code, 'detail': detail[:200]}
    if path is not None:
        item['path'] = path
    gaps.append(item)


def _lines(text: Any) -> list[str] | None:
    if not isinstance(text, str) or len(text) > MAX_OUTPUT or has_control(text, _REPORT_SEPARATORS):
        return None
    lines = text.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    return lines if len(lines) <= MAX_LINES else None


def _package_name(value: str) -> str | None:
    if not _PACKAGE.fullmatch(value):
        return None
    return value.split(':', 1)[0]


def parse_search(paths: list[str], stdout: Any, stderr: Any, returncode: Any) -> dict[str, Any]:
    """Reduce ``dpkg-query -S -- <paths>`` output to per-path ownership.

    Returns ``{'complete': bool, 'paths': {path: {'owners': [...], 'diverted': bool}}, 'gaps': [...]}``.
    ``complete`` is false (and every path is unusable) when the output cannot be fully explained."""
    gaps: list[dict[str, Any]] = []
    failed = {'complete': False, 'paths': {}, 'gaps': gaps}
    out, err = _lines(stdout), _lines(stderr)
    if out is None or err is None or type(returncode) is not int:
        _gap(gaps, 'malformed_search_output', 'dpkg-query -S output, stderr or exit status is malformed or over limit.')
        return failed
    wanted = set(paths)
    found: dict[str, dict[str, Any]] = {}
    pending = None
    for line in out:
        diversion = re.fullmatch(r'(?:local diversion|diversion by ([a-z0-9][a-z0-9+.-]+)) (from|to): (/.*)', line)
        if pending is not None and (not diversion or diversion.group(2) != 'to' or diversion.group(1) != pending[0]):
            _gap(gaps, 'unexpected_search_line', 'A diversion has no matching destination.')
            return failed
        if diversion:
            if diversion.group(2) == 'to' and pending is None:
                _gap(gaps, 'unexpected_search_line', 'A diversion has no matching source.')
                return failed
            pending = (diversion.group(1),) if diversion.group(2) == 'from' else None
            target = diversion.group(3)
            # A queried diversion destination can be reported only on the
            # 'to' line. It remains diverted, never an unowned custom file.
            if diversion.group(2) == 'to' and target in wanted:
                found.setdefault(target, {'owners': [], 'diverted': False})['diverted'] = True
            if diversion.group(2) == 'from':
                if target not in wanted:
                    _gap(gaps, 'unexpected_search_line', 'A diversion line names a path that was not queried.')
                    return failed
                found.setdefault(target, {'owners': [], 'diverted': False})['diverted'] = True
            continue
        owners, separator, owned = line.partition(': ')
        if not separator or owned not in wanted:
            _gap(gaps, 'unexpected_search_line', 'dpkg-query -S printed a line that is not an owner of a queried path.')
            return failed
        names = [_package_name(item) for item in owners.split(', ')]
        if any(name is None for name in names):
            _gap(gaps, 'unexpected_search_line', 'An owner is not a well-formed package name.')
            return failed
        record = found.setdefault(owned, {'owners': [], 'diverted': False})
        if record['owners']:
            _gap(gaps, 'duplicate_search_line', 'A queried path was reported twice.')
            return failed
        record['owners'] = sorted(set(names))
    if pending is not None:
        _gap(gaps, 'unexpected_search_line', 'A diversion has no matching destination.')
        return failed
    missing = set()
    for line in err:
        if not line.startswith(_NO_PATH) or line[len(_NO_PATH):] not in wanted:
            _gap(gaps, 'unexpected_search_stderr', 'dpkg-query -S wrote an unexpected error.')
            return failed
        missing.add(line[len(_NO_PATH):])
    if returncode != (1 if missing else 0):
        _gap(gaps, 'unexpected_search_status', 'The dpkg-query -S exit status does not match its output.')
        return failed
    for path in paths:
        record = found.get(path)
        if path in missing:
            if record is not None:
                _gap(gaps, 'conflicting_search_output', 'A path was reported both owned and unowned.', path)
                return failed
            found[path] = {'owners': [], 'diverted': False}
        elif record is None or (not record['owners'] and not record['diverted']):
            _gap(gaps, 'path_not_reported', 'dpkg-query -S did not report a queried path.', path)
            return failed
    return {'complete': True, 'paths': found, 'gaps': gaps}


def parse_packages(stdout: Any, returncode: Any = 0) -> dict[str, Any]:
    """Reduce ``dpkg-query -W -f '${binary:Package}\\t${Version}\\n${Conffiles}\\n'`` output.

    Returns ``{'complete': bool, 'packages': {name: {'version', 'conffiles': {path: {'md5', 'flags'}}}}}``."""
    gaps: list[dict[str, Any]] = []
    failed = {'complete': False, 'packages': {}, 'gaps': gaps}
    out = _lines(stdout)
    if out is None or returncode != 0:
        _gap(gaps, 'malformed_package_output', 'dpkg-query -W output is malformed, over limit or did not succeed.')
        return failed
    packages: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for line in out:
        if line.startswith(' '):
            fields = line[1:].split(' ')
            if current is None or len(fields) < 2 or not fields[0].startswith('/') or not set(fields[2:]) <= _CONFFILE_FLAGS:
                _gap(gaps, 'malformed_package_output', 'A conffile line is malformed or precedes its package.')
                return failed
            md5 = fields[1]
            if md5 != 'newconffile' and not _HEX32.fullmatch(md5):
                _gap(gaps, 'malformed_package_output', 'A conffile digest is not an md5 value.')
                return failed
            if fields[0] in current['conffiles']:
                _gap(gaps, 'malformed_package_output', 'A conffile is listed twice for one package.')
                return failed
            current['conffiles'][fields[0]] = {'md5': None if md5 == 'newconffile' else md5, 'flags': sorted(set(fields[2:]))}
            continue
        if line == '':
            # ${Conffiles} expands to nothing for a package with none; the format's own newline remains.
            continue
        name, separator, version = line.partition('\t')
        package = _package_name(name) if separator else None
        if package is None or not _VERSION.fullmatch(version):
            _gap(gaps, 'malformed_package_output', 'A package line is not <package>\\t<version>.')
            return failed
        if package in packages:
            _gap(gaps, 'duplicate_package', f'{package} has more than one installed record (multi-arch).')
            return failed
        current = packages[package] = {'version': version, 'conffiles': {}}
    return {'complete': True, 'packages': packages, 'gaps': gaps}


def evaluate(files: Any, search: Any, packages: Any, *, schema: str, contract_version: int, max_files: int,
             accepts_path: Callable[[Any], bool], label: str, role_key: str,
             describe: Callable[[str], str],
             generated: Callable[[str], bool] | None = None,
             archive: dict[tuple[str, str, str, str], str] | None = None) -> dict[str, Any]:
    """Classify each observed file of one contract.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files the contract's program reads (the
    inventory's own digests of the same bytes); ``accepts_path`` refuses any other path. ``search``: ``{'stdout', 'stderr', 'returncode'}`` from
    ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W``
    for every owner that search reported, or ``None`` when no path had an owner. ``label`` names the
    files in gap text, and ``describe(path)`` gives each record's role, stored under ``role_key``.
    ``generated(path)``, when given, names paths a maintainer script or generator writes rather than
    a package ships. Such a path is classified as generator output (``unverifiable``) only when the
    complete ownership query found no owner and no diversion; otherwise it is classified like any
    other path, so an unexpected owner or an incomplete query is never hidden."""
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {'schema': schema, 'contract_version': contract_version,
                              'provenance_contract_version': startup_provenance.CONTRACT_VERSION,
                              'records': [], 'complete': False, 'gaps': gaps,
                              'safety': 'not_assessed', 'authorizes_response': False}
    if not isinstance(files, list) or not files or len(files) > max_files:
        _gap(gaps, 'malformed_files', f'Files must be a list of 1 to {max_files} observed {label} files.')
        return result
    observed: list[dict[str, str]] = []
    for item in files:
        if (not isinstance(item, dict) or not accepts_path(item.get('path'))
                or not isinstance(item.get('sha256'), str) or not _HEX64.fullmatch(item['sha256'])
                or not isinstance(item.get('md5'), str) or not _HEX32.fullmatch(item['md5'])):
            _gap(gaps, 'malformed_files', f'Each file needs a {label} path and SHA-256 and md5 digests.')
            return result
        if any(entry['path'] == item['path'] for entry in observed):
            _gap(gaps, 'malformed_files', 'A file is listed twice.', item['path'])
            return result
        observed.append({'path': item['path'], 'sha256': item['sha256'], 'md5': item['md5']})
    paths = [item['path'] for item in observed]
    search = search if isinstance(search, dict) else {}
    ownership = parse_search(paths, search.get('stdout'), search.get('stderr'), search.get('returncode'))
    gaps.extend(ownership['gaps'])
    owners = sorted({name for record in ownership['paths'].values() for name in record['owners']})
    installed: dict[str, Any] = {'complete': True, 'packages': {}, 'gaps': []}
    if ownership['complete'] and owners:
        packages = packages if isinstance(packages, dict) else {}
        installed = parse_packages(packages.get('stdout'), packages.get('returncode'))
        gaps.extend(installed['gaps'])
        if installed['complete'] and set(installed['packages']) != set(owners):
            _gap(gaps, 'package_records_mismatch', 'dpkg-query -W did not report exactly the owning packages.')
            installed = {'complete': False, 'packages': {}, 'gaps': []}
    # A conffile that several installed packages list cannot be attributed to one recorded digest.
    claimed: dict[str, int] = {}
    for record in installed['packages'].values():
        for path in record['conffiles']:
            claimed[path] = claimed.get(path, 0) + 1
    for item in observed:
        record = ownership['paths'].get(item['path'])
        evidence: dict[str, Any] = {'path': item['path'], 'observed_sha256': item['sha256'], 'observed_md5': item['md5']}
        extra: list[dict[str, Any]] = []
        if ownership['complete'] and installed['complete'] and record is not None:
            names = record['owners']
            evidence['ownership'] = {'complete': True, 'diverted': record['diverted'],
                                     'owners': [{'package': name, 'version': installed['packages'][name]['version']} for name in names]}
            if len(names) == 1:
                conffile = installed['packages'][names[0]]['conffiles'].get(item['path'])
                if conffile is not None and claimed.get(item['path'], 0) > 1:
                    _gap(extra, 'conffile_claimed_twice', 'More than one installed package lists this conffile.')
                    evidence['ownership']['complete'] = False
                elif conffile is not None and conffile['flags']:
                    _gap(extra, 'obsolete_conffile', 'dpkg marks this conffile ' + ' and '.join(conffile['flags']) + '; the owner no longer ships it as installed.')
                    evidence['ownership']['complete'] = False
                elif conffile is not None and conffile['md5'] is not None:
                    evidence['package_db_digest'] = {'package': names[0], 'version': installed['packages'][names[0]]['version'],
                                                     'algorithm': 'md5', 'value': conffile['md5']}
                elif conffile is not None:
                    _gap(extra, 'conffile_digest_pending', 'dpkg has not recorded a digest for this conffile (newconffile).')
                else:
                    _gap(extra, 'not_a_conffile', 'The owner does not list this path as a conffile; package md5sums were not compared.')
            elif not names and not record['diverted'] and generated is not None and generated(item['path']):
                evidence['source'] = 'generator'
        database = evidence.get('package_db_digest')
        if archive and database and not record['diverted']:
            key = (database['package'], database['version'], item['path'], database['value'])
            if key in archive:
                evidence['authenticated_artifact'] = {'package': key[0], 'version': key[1], 'sha256': archive[key]}
        classified = startup_provenance.classify(evidence)
        classified[role_key] = describe(item['path'])
        classified['gaps'] = extra + classified['gaps']
        result['records'].append(classified)
    result['complete'] = ownership['complete'] and installed['complete'] and all(
        record['provenance'] != 'unknown' for record in result['records'])
    return result
