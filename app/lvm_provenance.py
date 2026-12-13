"""Pure package-provenance contract for the LVM2 configuration cascade (roadmap F, #1599 increment 6).

``lvm`` commands, ``lvmlockctl --kill`` and the root ``dmeventd`` daemon take the programs and plugin
libraries they run from ``/etc/lvm/lvm.conf``, ``/etc/lvm/lvmlocal.conf`` and each host-tag file
``/etc/lvm/lvm_<tag>.conf`` (see ``app/lvm_commands``). This module classifies where each of those
files came from, using the shared Debian package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed cascade file, plus
  ``dpkg-query -S`` and ``dpkg-query -W ${Conffiles}`` output, and returns one
  ``app/startup_provenance.classify()`` record per file.
- ``setting_origins`` joins an ``app/lvm_commands.assess()`` result with those records. It says, for
  every program or library setting, whether its effective value comes from the build default or
  from a file, and that file's provenance class. A setting configured in a ``custom``, ``modified``,
  ``unverifiable`` or unclassified file is listed for review.

The module performs no I/O and runs nothing. It never authenticates anything: a matching md5 comes
from the target's own database, so the best class is ``unverifiable`` with basis
``package_db_digest_match``. ``safety`` stays ``not_assessed`` and ``authorizes_response`` is always
false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, lvm2 2.03.16-3ubuntu3.2):

- ``dpkg-query -S -- /etc/lvm/lvm.conf /etc/lvm/lvmlocal.conf /etc/lvm/lvm_db.conf`` prints
  ``lvm2: /etc/lvm/lvm.conf`` and ``lvm2: /etc/lvm/lvmlocal.conf``, writes
  ``dpkg-query: no path found matching pattern /etc/lvm/lvm_db.conf`` to stderr, and exits 1. The
  package ships no host-tag file, so an observed ``lvm_<tag>.conf`` is normally ``custom``.
- ``dpkg-query -W`` lists both files as lvm2 conffiles (with the ``/etc/lvm/profile/*.profile``
  conffiles, which this contract ignores). An edited ``lvm.conf`` keeps the recorded md5, so it is
  ``modified`` with basis ``package_db_digest_differs``.

Profiles (``/etc/lvm/profile``), ``--config``, ``LVM_SYSTEM_DIR`` and initramfs copies are not part of
the cascade ``app/lvm_commands`` models, so they are not classified here either.
"""
from __future__ import annotations

from typing import Any

from app import dpkg_provenance, lvm_commands, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.lvm_provenance.v1'
SYSTEM_DIR = lvm_commands.SYSTEM_DIR
MAIN = SYSTEM_DIR + '/lvm.conf'
LOCAL = SYSTEM_DIR + '/lvmlocal.conf'
# lvm.conf and lvmlocal.conf, plus one file per host tag lvm_commands accepts.
MAX_FILES = 2 + lvm_commands.MAX_TAGS
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')


def _tag_file_tag(path: str) -> str | None:
    prefix = SYSTEM_DIR + '/lvm_'
    if not path.startswith(prefix) or not path.endswith('.conf'):
        return None
    tag = path[len(prefix):-len('.conf')]
    # The tag grammar lvm_commands applies before it loads lvm_<tag>.conf.
    if not lvm_commands._TAG_RE.fullmatch(tag) or tag.startswith('-') or tag in ('.', '..'):
        return None
    return tag


def lvm_path(path: Any) -> bool:
    """True for ``/etc/lvm/lvm.conf``, ``/etc/lvm/lvmlocal.conf`` and ``/etc/lvm/lvm_<tag>.conf``
    with a tag LVM accepts."""
    if not isinstance(path, str) or len(path) > 4096 or dpkg_provenance.has_control(path):
        return False
    return path in (MAIN, LOCAL) or _tag_file_tag(path) is not None


def _describe(path: str) -> str:
    if path == MAIN:
        return 'main'
    if path == LOCAL:
        return 'local'
    return 'host_tag'


def evaluate_rpm(files, searches, packages):
    """Classify the same cascade using local RPM ownership and digest evidence."""
    from app import rpm_provenance
    return rpm_provenance.evaluate(
        files, searches, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=lvm_path, label='LVM configuration', role_key='lvm_file', describe=_describe)


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed LVM cascade file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the cascade files observed on the target (the
    inventory's own digests of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}``
    from ``dpkg-query -S -- <paths>``. ``packages``: ``{'stdout', 'returncode'}`` from
    ``dpkg-query -W`` for every owner that search reported, or ``None`` when no path had an owner.
    Each record carries ``lvm_file``: ``main``, ``local`` or ``host_tag``."""
    return dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=MAX_FILES,
        accepts_path=lvm_path, label='LVM configuration', role_key='lvm_file', describe=_describe)


def setting_origins(assessment: Any, provenance: Any) -> dict[str, Any]:
    """Attach the provenance of each setting's source file to an ``lvm_commands.assess()`` result.

    Every setting yields ``{'setting', 'kind', 'runner', 'value_source', 'configured_in',
    'file_provenance', 'file_basis', 'changed_from_default'}``. ``value_source`` is ``build_default``
    or ``file``. ``configured_in`` is the file that names the setting, even when LVM fell back to the
    build default (for example a wrong type); its provenance is still reported, because that file is
    what an administrator would review. ``file_provenance`` is ``not_configured`` when no file names
    the setting, and ``unknown`` when the file has no complete provenance record.

    ``review`` lists the settings named in a file whose class is in ``REVIEW_CLASSES``. The result is
    ``complete`` only when both inputs are complete and every naming file was classified."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'settings': [],
                              'review': [], 'complete': False, 'gaps': [],
                              'safety': 'not_assessed', 'authorizes_response': False}
    gaps = result['gaps']
    if not isinstance(assessment, dict) or not isinstance(assessment.get('settings'), list):
        gaps.append({'code': 'malformed_assessment', 'detail': 'The LVM assessment has no settings list.'})
        return result
    if assessment.get('system_dir', SYSTEM_DIR) != SYSTEM_DIR:
        gaps.append({'code': 'unsupported_system_dir', 'detail': f'Only the {SYSTEM_DIR} cascade is classified.'})
        return result
    records: dict[str, dict[str, Any]] = {}
    provenance_complete = False
    if isinstance(provenance, dict) and provenance.get('schema') == SCHEMA and isinstance(provenance.get('records'), list):
        provenance_complete = provenance.get('complete') is True
        for record in provenance['records']:
            if isinstance(record, dict) and isinstance(record.get('path'), str):
                records.setdefault(record['path'], record)
    else:
        gaps.append({'code': 'malformed_provenance', 'detail': 'No LVM provenance result was supplied.'})
    classified_all = True
    for entry in assessment['settings']:
        if not isinstance(entry, dict) or not isinstance(entry.get('setting'), str):
            gaps.append({'code': 'malformed_assessment', 'detail': 'A setting entry is malformed.'})
            return result
        path = entry.get('configured_in')
        origin: dict[str, Any] = {
            'setting': entry['setting'], 'kind': entry.get('kind'), 'runner': entry.get('runner'),
            'value_source': 'build_default' if entry.get('source') == 'build_default' else 'file',
            'configured_in': path if isinstance(path, str) else None,
            'changed_from_default': entry.get('changed_from_default') is True,
        }
        if origin['configured_in'] is None:
            origin['file_provenance'] = 'not_configured'
            origin['file_basis'] = None
        else:
            record = records.get(origin['configured_in'])
            provenance_class = record.get('provenance') if record else None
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
                result['review'].append(entry['setting'])
        result['settings'].append(origin)
    if not classified_all:
        gaps.append({'code': 'setting_file_unclassified',
                     'detail': 'A file that names a setting has no complete provenance record.'})
    result['complete'] = assessment.get('complete') is True and provenance_complete and classified_all
    return result
