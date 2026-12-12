"""Shared fail-closed reducers for RPM package-database provenance evidence (roadmap F, #1632).

The RPM counterpart of ``app/dpkg_provenance``. A startup-scope contract classifies where a
configuration file came from, using text the target's own RPM database printed:

- ``parse_owner`` reduces one ``rpm -qf --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'
  -- <path>`` call to that path's owning packages. Use one call per path. With several paths in one
  call, rpm prints the owners of every path one after another with no path, so the lines cannot be
  mapped back to the paths that were queried.
- ``parse_packages`` reduces one ``rpm -q --qf QUERYFORMAT -- <NAME-EPOCH:VERSION-RELEASE.ARCH>...``
  call for the owners to each owner's recorded file digests, file states and file flags.
- ``evaluate`` turns those, plus the inventory's own digests of each observed file, into
  ``app/startup_provenance.classify()`` records.

The module performs no I/O and runs nothing. It never authenticates anything. RPM records a digest
for every regular file it installs, not only for configuration files. A matching digest comes from
the target's own database, which the target could rewrite together with the file. So the best result
is ``unverifiable`` with basis ``package_db_digest_match``; ``verified_default`` needs an
authenticated vendor artifact, which this evidence does not supply. A complete query that finds no
owner is ``custom``. Neither class says anything about safety (``safety`` stays ``not_assessed``),
and ``authorizes_response`` is always false.

The output formats were checked natively with RPM 4.18.2, against packages built and installed into a
scratch database:

- An owned path prints one ``<name>\\t<epoch>:<version>-<release>.<arch>`` line per owner. A path
  that two packages share prints both, and the exit status is 0.
- An unowned existing path prints ``file <path> is not owned by any package`` to **stdout** and makes
  the exit status 1. A path that does not exist prints ``error: file <path>: No such file or
  directory`` to stderr instead. This reducer treats that as unexplained, because the inventory
  observed the file.
- ``rpm -q`` accepts ``<name>-<epoch>:<version>-<release>.<arch>``. The ``[...]`` iteration prints
  one line per packaged file. ``%{=TAG}`` repeats a package-level value on every line.
  ``FILEDIGESTALGO`` 8 is SHA-256 and 1 is MD5. ``FILESTATES:fstate`` is ``normal`` for an installed
  file. ``FILEFLAGS:fflags`` letters include ``c`` (config), ``n`` (noreplace) and ``g`` (ghost).
  Ghosts, directories and symlinks have an empty digest.

Fail-closed rules: an unexplained line, a duplicate owner, an owner whose file list was not reported
exactly once, a path that is missing from its owner's file list or listed twice, NUL or control
characters, or over-limit input make the affected paths (or the whole evaluation) ``unknown`` with a
gap. A file that is ghost, not in the ``normal`` state or without a digest, or whose digest algorithm
is not MD5 or SHA-256, is classified only by ownership. A path that the calling contract does not
accept is refused.
"""
from __future__ import annotations

import re
from typing import Any, Callable

from app import startup_provenance
from app.dpkg_provenance import MAX_GAPS, MAX_LINES, MAX_OUTPUT, has_control  # noqa: F401

# The query formats the agent must use; the parsers below accept exactly these shapes.
OWNER_FORMAT = '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'
PACKAGE_FORMAT = ('[%{=NAME}\\t%{=EPOCHNUM}:%{=VERSION}-%{=RELEASE}.%{=ARCH}\\t%{=FILEDIGESTALGO}\\t'
                  '%{FILEDIGESTS}\\t%{FILESTATES:fstate}\\t%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n]')

_HEX64 = re.compile(r'[0-9a-f]{64}')
_HEX32 = re.compile(r'[0-9a-f]{32}')
# RPM names, and an EVRA within startup_provenance's version grammar (so no ``^`` snapshot markers).
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._-]*')
_EVRA = re.compile(r'[0-9]+:[A-Za-z0-9+._~]+-[A-Za-z0-9+._~]+\.[A-Za-z0-9_]+')
# FILEDIGESTALGO values: RPM treats a package without the tag as MD5.
_ALGORITHMS = {'1': 'md5', '8': 'sha256', '(none)': 'md5'}
_FLAGS = re.compile(r'[a-z]*')
_REPORT_SEPARATORS = frozenset('\t\n')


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


def identity(name: str, evra: str) -> str:
    """The ``rpm -q`` argument for one owner."""
    return f'{name}-{evra}'


def parse_owner(path: str, stdout: Any, stderr: Any, returncode: Any) -> dict[str, Any]:
    """Reduce one ``rpm -qf --qf OWNER_FORMAT -- <path>`` call.

    Returns ``{'complete': bool, 'owners': [(name, evra), ...], 'gaps': [...]}``. ``owners`` is empty
    for an unowned path and is not usable when ``complete`` is false."""
    gaps: list[dict[str, Any]] = []
    failed = {'complete': False, 'owners': [], 'gaps': gaps}
    out, err = _lines(stdout), _lines(stderr)
    if out is None or err is None or type(returncode) is not int:
        _gap(gaps, 'malformed_owner_output', 'rpm -qf output, stderr or exit status is malformed or over limit.', path)
        return failed
    if err:
        _gap(gaps, 'unexpected_owner_stderr', 'rpm -qf wrote an error for this path.', path)
        return failed
    if out == [f'file {path} is not owned by any package']:
        if returncode != 1:
            _gap(gaps, 'unexpected_owner_status', 'The rpm -qf exit status does not match its output.', path)
            return failed
        return {'complete': True, 'owners': [], 'gaps': gaps}
    owners: list[tuple[str, str]] = []
    for line in out:
        name, separator, evra = line.partition('\t')
        if not separator or not _NAME.fullmatch(name) or not _EVRA.fullmatch(evra):
            _gap(gaps, 'unexpected_owner_line', 'rpm -qf printed a line that is not <name>\\t<epoch>:<version>-<release>.<arch>.', path)
            return failed
        if (name, evra) in owners:
            _gap(gaps, 'duplicate_owner', 'rpm -qf reported the same owner twice.', path)
            return failed
        owners.append((name, evra))
    if not owners or returncode != 0:
        _gap(gaps, 'unexpected_owner_status', 'rpm -qf reported no owner, or its exit status does not match its output.', path)
        return failed
    return {'complete': True, 'owners': owners, 'gaps': gaps}


def parse_packages(stdout: Any, stderr: Any = '', returncode: Any = 0) -> dict[str, Any]:
    """Reduce one ``rpm -q --qf PACKAGE_FORMAT -- <owners>`` call.

    Returns ``{'complete': bool, 'packages': {(name, evra): {path: {'algorithm', 'digest', 'state',
    'flags'}}}}``. ``algorithm`` is ``md5``, ``sha256`` or ``None`` (unsupported), and ``digest`` is
    ``None`` when the package recorded none."""
    gaps: list[dict[str, Any]] = []
    failed = {'complete': False, 'packages': {}, 'gaps': gaps}
    out, err = _lines(stdout), _lines(stderr)
    # ``type(...) is int`` rejects bool (False == 0) and float (0.0 == 0) exit statuses.
    if out is None or err is None or err or type(returncode) is not int or returncode != 0:
        _gap(gaps, 'malformed_package_output', 'rpm -q output is malformed, over limit or did not succeed.')
        return failed
    packages: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for line in out:
        fields = line.split('\t', 6)
        if len(fields) != 7:
            _gap(gaps, 'malformed_package_output', 'An rpm -q line does not have the seven requested fields.')
            return failed
        name, evra, algo, digest, state, flags, path = fields
        if (not _NAME.fullmatch(name) or not _EVRA.fullmatch(evra) or not path.startswith('/')
                or not _FLAGS.fullmatch(flags) or not state or len(state) > 32):
            _gap(gaps, 'malformed_package_output', 'An rpm -q line has a malformed package, path, state or flags.')
            return failed
        algorithm = _ALGORITHMS.get(algo)
        if digest == '':
            value = None
        elif algorithm == 'sha256' and _HEX64.fullmatch(digest) or algorithm == 'md5' and _HEX32.fullmatch(digest):
            value = digest
        elif algorithm is None and re.fullmatch(r'[0-9]+', algo) and re.fullmatch(r'[0-9a-f]+', digest):
            value = None
        else:
            _gap(gaps, 'malformed_package_output', 'A file digest does not match its package digest algorithm.')
            return failed
        files = packages.setdefault((name, evra), {})
        if path in files:
            _gap(gaps, 'malformed_package_output', 'A file is listed twice for one package.', path)
            return failed
        files[path] = {'algorithm': algorithm, 'digest': value, 'state': state, 'flags': flags}
    return {'complete': True, 'packages': packages, 'gaps': gaps}


def evaluate(files: Any, searches: Any, packages: Any, *, schema: str, contract_version: int, max_files: int,
             accepts_path: Callable[[Any], bool], label: str, role_key: str,
             describe: Callable[[str], str]) -> dict[str, Any]:
    """Classify each observed file of one contract from RPM evidence.

    ``files``: ``[{'path', 'sha256', 'md5'?}]`` for the files the contract's program reads (the
    inventory's own digests of the same bytes); ``accepts_path`` refuses any other path.
    ``searches``: one ``{'path', 'stdout', 'stderr', 'returncode'}`` per file, in any order, from
    ``rpm -qf``. ``packages``: ``{'stdout', 'stderr', 'returncode'}`` from ``rpm -q`` for every owner
    that the searches reported, or ``None`` when no path had an owner. ``label`` names the files in
    gap text, and ``describe(path)`` gives each record's role, stored under ``role_key``."""
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {'schema': schema, 'contract_version': contract_version,
                              'provenance_contract_version': startup_provenance.CONTRACT_VERSION,
                              'package_manager': 'rpm', 'records': [], 'complete': False, 'gaps': gaps,
                              'safety': 'not_assessed', 'authorizes_response': False}
    if not isinstance(files, list) or not files or len(files) > max_files:
        _gap(gaps, 'malformed_files', f'Files must be a list of 1 to {max_files} observed {label} files.')
        return result
    observed: list[dict[str, Any]] = []
    for item in files:
        if (not isinstance(item, dict) or not accepts_path(item.get('path'))
                or not isinstance(item.get('sha256'), str) or not _HEX64.fullmatch(item['sha256'])
                or (item.get('md5') is not None and (not isinstance(item['md5'], str) or not _HEX32.fullmatch(item['md5'])))):
            _gap(gaps, 'malformed_files', f'Each file needs a {label} path and a SHA-256 digest.')
            return result
        if any(entry['path'] == item['path'] for entry in observed):
            _gap(gaps, 'malformed_files', 'A file is listed twice.', item['path'])
            return result
        observed.append({'path': item['path'], 'sha256': item['sha256'], 'md5': item.get('md5')})
    paths = [item['path'] for item in observed]
    if (not isinstance(searches, list) or len(searches) != len(paths)
            or any(not isinstance(item, dict) for item in searches)
            or sorted(str(item.get('path')) for item in searches) != sorted(paths)):
        _gap(gaps, 'malformed_searches', f'Exactly one rpm -qf result is needed for each observed {label} file.')
        return result
    ownership = {item['path']: parse_owner(item['path'], item.get('stdout'), item.get('stderr'), item.get('returncode'))
                 for item in searches}
    for record in ownership.values():
        gaps.extend(record['gaps'])
    owners = sorted({owner for record in ownership.values() if record['complete'] for owner in record['owners']})
    installed: dict[str, Any] = {'complete': True, 'packages': {}, 'gaps': []}
    if owners:
        packages = packages if isinstance(packages, dict) else {}
        installed = parse_packages(packages.get('stdout'), packages.get('stderr', ''), packages.get('returncode'))
        gaps.extend(installed['gaps'])
        if installed['complete'] and set(installed['packages']) != set(owners):
            _gap(gaps, 'package_records_mismatch', 'rpm -q did not report exactly the owning packages.')
            installed = {'complete': False, 'packages': {}, 'gaps': []}
    for item in observed:
        record = ownership[item['path']]
        evidence: dict[str, Any] = {'path': item['path'], 'observed_sha256': item['sha256']}
        if item['md5'] is not None:
            evidence['observed_md5'] = item['md5']
        extra: list[dict[str, Any]] = []
        if record['complete'] and installed['complete']:
            names = record['owners']
            evidence['ownership'] = {'complete': True, 'diverted': False,
                                     'owners': [{'package': name, 'version': evra} for name, evra in names]}
            for owner in names:
                if item['path'] not in installed['packages'][owner]:
                    _gap(extra, 'path_not_in_package', f'{owner[0]} does not list this path in its file list.')
                    evidence['ownership']['complete'] = False
            if len(names) == 1 and evidence['ownership']['complete']:
                entry = installed['packages'][names[0]][item['path']]
                if 'g' in entry['flags']:
                    _gap(extra, 'ghost_file', 'The owner declares this path as a ghost file, so it ships no content to compare.')
                elif entry['state'] != 'normal':
                    _gap(extra, 'file_state_not_normal', f'RPM reports this file state as {entry["state"]}, not normal.')
                elif entry['algorithm'] is None:
                    _gap(extra, 'unsupported_digest_algorithm', 'The owner records file digests with an algorithm other than MD5 or SHA-256.')
                elif entry['digest'] is None:
                    _gap(extra, 'no_package_digest', 'The owner recorded no digest for this path.')
                else:
                    evidence['package_db_digest'] = {'package': names[0][0], 'version': names[0][1],
                                                     'algorithm': entry['algorithm'], 'value': entry['digest']}
        classified = startup_provenance.classify(evidence)
        classified[role_key] = describe(item['path'])
        classified['gaps'] = extra + classified['gaps']
        result['records'].append(classified)
    result['complete'] = (all(record['complete'] for record in ownership.values()) and installed['complete']
                          and all(record['provenance'] != 'unknown' for record in result['records']))
    return result
