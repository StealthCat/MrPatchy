"""Pure package-provenance contract for TCP wrappers access tables (roadmap F, #1390 increment 5).

libwrap-linked daemons run the ``spawn``, ``twist`` and ``aclexec`` commands that ``/etc/hosts.allow``
and ``/etc/hosts.deny`` name (see ``app/tcp_wrappers``). This module classifies where each of those
two files came from, using the shared Debian package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed table, plus
  ``dpkg-query -S`` and ``dpkg-query -W ${Conffiles}`` output, and returns one
  ``app/startup_provenance.classify()`` record per file.
- ``command_origins`` joins an ``app/tcp_wrappers.resolve()`` result with those records. Every
  command carries its file's provenance class, and a reachable command in a ``custom``,
  ``modified``, ``unverifiable`` or unclassified file is listed for review.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, ``libwrap0`` and ``tcpd`` 7.6.q-33):

- No package owns either file. ``dpkg-query -S -- /etc/hosts.allow /etc/hosts.deny`` writes
  ``dpkg-query: no path found matching pattern <path>`` for both to stderr and exits 1.
- ``libwrap0``'s ``postinst configure`` writes each file from a fixed comment-only here-document
  when the path does not exist, and never touches an existing file. A stock table is therefore
  unowned, and dpkg ownership alone would call it ``custom``.

So an unowned file whose SHA-256 equals one of the ``POSTINST_TEMPLATES`` digests below is
reclassified as ``unverifiable`` with basis ``maintainer_script_template``. The digests are the exact
bytes the 7.6.q-33 postinst writes; earlier package versions are not claimed. A template table has no
entries, so it names no commands. The match is a comparison against text built into this contract,
not an authenticated artifact: it never yields ``verified_default``. An unowned file with any other
bytes stays ``custom``. If a future package ships either path, dpkg ownership is used as for any other
contract. ``safety`` stays ``not_assessed`` and ``authorizes_response`` is always false.

Not covered: RPM-family ``setup`` ownership of the tables (RHEL 7 and older), which running daemons
link ``libwrap.so.0``, and AI classification of the commands.
"""
from __future__ import annotations

from typing import Any

from app import dpkg_provenance, startup_provenance, tcp_wrappers

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.tcp_wrappers_provenance.v1'
HOSTS_ALLOW = tcp_wrappers.HOSTS_ALLOW
HOSTS_DENY = tcp_wrappers.HOSTS_DENY
MAX_FILES = 2
# Classes whose bytes are not shown to match what a package or its maintainer script installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
# SHA-256 of the exact bytes libwrap0's postinst writes when the path is absent, per table and the
# package versions whose postinst was checked natively.
POSTINST_TEMPLATES: dict[str, dict[str, tuple[str, ...]]] = {
    HOSTS_ALLOW: {'9eadbcd7ec16f4e5961ad2035c0228de7c22b2ba0f6761df63b1b3d9bad9d0a7': ('7.6.q-33',)},
    HOSTS_DENY: {'1d0a326106184ef6c389d685e061ba7737de6f7f60c600ec66b19682c53c08d1': ('7.6.q-33',)},
}


def table_path(path: Any) -> bool:
    """True only for ``/etc/hosts.allow`` and ``/etc/hosts.deny``."""
    return isinstance(path, str) and path in (HOSTS_ALLOW, HOSTS_DENY)


def _describe(path: str) -> str:
    return 'hosts_allow' if path == HOSTS_ALLOW else 'hosts_deny'


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed TCP wrappers table.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the tables observed on the target (the inventory's
    own digests of the same bytes; an absent table is simply not listed). ``search``:
    ``{'stdout', 'stderr', 'returncode'}`` from ``dpkg-query -S -- <paths>``. ``packages``:
    ``{'stdout', 'returncode'}`` from ``dpkg-query -W`` for every owner that search reported, or
    ``None`` when no path had an owner. Each record carries ``table``: ``hosts_allow`` or
    ``hosts_deny``."""
    result = dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=table_path, label='TCP wrappers table', role_key='table', describe=_describe)
    digests = {item['path']: item['sha256'] for item in files} if result['records'] else {}
    for record in result['records']:
        # Only a complete query that found no owner and no diversion reaches custom/no_owning_package.
        if record.get('provenance') != 'custom' or record.get('basis') != 'no_owning_package':
            continue
        versions = POSTINST_TEMPLATES[record['path']].get(digests[record['path']])
        if versions is None:
            continue
        record['provenance'] = 'unverifiable'
        record['basis'] = 'maintainer_script_template'
        record['verification'] = 'none'
        record['generated_by'] = {'package': 'libwrap0', 'script': 'postinst', 'versions': list(versions)}
        record['gaps'].append({
            'code': 'maintainer_script_template',
            'detail': 'No package owns this file. Its bytes equal the comment-only template libwrap0 '
                      + ', '.join(versions) + ' postinst writes; that is not an authenticated comparison.'})
    return result


def command_origins(resolution: Any, provenance: Any) -> dict[str, Any]:
    """Attach each table's provenance to the commands of a ``tcp_wrappers.resolve()`` result.

    Every command yields ``{'path', 'line', 'option', 'command', 'reachable', 'file_provenance',
    'file_basis'}``. ``file_provenance`` is ``unknown`` with basis ``no_provenance_record`` when the
    file has no provenance record. ``review`` lists ``{'path', 'line', 'option'}`` for each reachable
    command whose file class is in ``REVIEW_CLASSES``. The result is ``complete`` only when both inputs
    are complete and every file that names a command was classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'commands': [],
                              'review': [], 'complete': False, 'gaps': [],
                              'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if (not isinstance(resolution, dict) or resolution.get('contract_version') != tcp_wrappers.CONTRACT_VERSION
            or not isinstance(resolution.get('commands'), list)):
        gaps.append({'code': 'malformed_resolution', 'detail': 'No TCP wrappers resolution was supplied.'})
        return result
    records: dict[str, dict[str, Any]] = {}
    provenance_complete = False
    if (isinstance(provenance, dict) and provenance.get('schema') == SCHEMA
            and isinstance(provenance.get('records'), list)):
        provenance_complete = provenance.get('complete') is True
        for record in provenance['records']:
            if isinstance(record, dict) and table_path(record.get('path')):
                records.setdefault(record['path'], record)
    else:
        gaps.append({'code': 'malformed_provenance', 'detail': 'No TCP wrappers provenance result was supplied.'})
    classified_all = True
    for entry in resolution['commands']:
        if (not isinstance(entry, dict) or not table_path(entry.get('path'))
                or entry.get('option') not in ('spawn', 'twist', 'aclexec')
                or type(entry.get('line')) is not int or not isinstance(entry.get('command'), str)
                or not isinstance(entry.get('reachable'), bool)):
            gaps.append({'code': 'malformed_resolution', 'detail': 'A command entry is malformed.'})
            result['commands'], result['review'] = [], []
            return result
        record = records.get(entry['path'])
        provenance_class = record.get('provenance') if record else None
        origin: dict[str, Any] = {'path': entry['path'], 'line': entry['line'], 'option': entry['option'],
                                  'command': entry['command'], 'reachable': entry['reachable']}
        if provenance_class not in startup_provenance.CLASSES:
            classified_all = False
            origin['file_provenance'], origin['file_basis'] = 'unknown', 'no_provenance_record'
        else:
            origin['file_provenance'], origin['file_basis'] = provenance_class, record.get('basis')
            if provenance_class == 'unknown':
                classified_all = False
        if entry['reachable'] and origin['file_provenance'] in REVIEW_CLASSES:
            result['review'].append({'path': entry['path'], 'line': entry['line'], 'option': entry['option']})
        result['commands'].append(origin)
    if not classified_all:
        gaps.append({'code': 'command_file_unclassified',
                     'detail': 'A file that names a command has no complete provenance record.'})
    result['complete'] = resolution.get('complete') is True and provenance_complete and classified_all
    return result
