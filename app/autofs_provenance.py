"""Pure package-provenance contract for the autofs master map and its selection files (roadmap F, #1375 increment 8).

automount runs as root. It reads ``/etc/autofs.conf`` and the service environment file to choose the master map,
then runs the program maps that map names (see ``app/autofs_program_maps`` and
``app/startup_inventory.autofs_view``). This module classifies where each of those files came from, using the
shared Debian package-database reducers in ``app/dpkg_provenance``:

- ``evaluate`` takes the inventory's SHA-256 and md5 of each observed file, plus ``dpkg-query -S`` and
  ``dpkg-query -W ${Conffiles}`` output, and returns one ``app/startup_provenance.classify()`` record per file.
- ``view_origins`` joins a Startup Files ``autofs_view`` result with those records. It says which file chose the
  master map, and the provenance class of every file automount reads and of the file that defines each
  master-map entry. Entries and files in a ``custom``, ``modified``, ``unverifiable`` or unclassified file are
  listed for review.

``complete`` means **evidence coverage**, as in ``app/lvm_provenance`` and ``app/ifplugd_provenance``. It never
means the files are stock or approved. In ``evaluate`` it is the package-database query coverage; a record's
own ``gaps`` (``template_digest_pinned``, ``ucf_managed_path``) disclose limits on that record's class and do
not make the result incomplete. In ``view_origins`` it also needs a determined selection and every read file
observed and classified. A file or entry whose class needs human review is listed in ``review`` and sets
``review.required``; that alone does not make the result incomplete.

The module performs no I/O and runs nothing. It never authenticates anything. ``safety`` stays ``not_assessed``
and ``authorizes_response`` is always false.

Native evidence (Ubuntu 24.04, dpkg 1.22.6, autofs 5.1.9-1ubuntu4 and 5.1.9-1ubuntu4.1):

- **No package owns the three files.** ``dpkg-query -S -- /etc/auto.master /etc/autofs.conf /etc/default/autofs``
  prints ``dpkg-query: no path found matching pattern <path>`` for each one to stderr and exits 1. The package's
  only dpkg conffile is ``/etc/init.d/autofs``. Plain dpkg ownership would call every stock file ``custom``.
- autofs's ``postinst configure`` registers each path with ``ucfr autofs /etc/<file>`` and installs it with
  ``ucf /usr/share/autofs/conffiles/<file> /etc/<file>``. The templates are package files listed in
  ``autofs.md5sums``. Both builds ship identical templates, and a fresh install leaves the three ``/etc`` files
  byte-for-byte equal to them.
- So an unowned, undiverted file from a complete query whose SHA-256 equals that template **for that path**
  becomes ``unverifiable`` with basis ``maintainer_script_template``. It is never ``verified_default``, because
  the digest is pinned here, not taken from an authenticated vendor artifact, and the target could have
  rewritten the file to the same bytes. Other unowned bytes stay ``custom``, with a gap saying the path is
  ucf-managed: an administrator's edit of the template and a template from an unlisted autofs version look
  the same in this evidence.
- ``dpkg-divert --local --no-rename --divert /etc/auto.master.distrib /etc/auto.master`` makes the same query
  print ``local diversion from:``/``to:`` lines on stdout and leaves the ``no path found`` line. A diverted path
  is ``unknown``.

``/etc/sysconfig/autofs`` (RPM family) is not classified here: RPM evidence is not part of this contract, so a
selection that reads it is ``unknown`` and incomplete.
"""
from __future__ import annotations

from typing import Any

from app import dpkg_provenance, startup_provenance

CONTRACT_VERSION = 1
SCHEMA = 'mrpatchy.autofs_provenance.v1'
MASTER = '/etc/auto.master'
CONF = '/etc/autofs.conf'
ENVIRONMENT = '/etc/default/autofs'
RPM_ENVIRONMENT = '/etc/sysconfig/autofs'
PATHS = (MASTER, CONF, ENVIRONMENT)
# Classes whose bytes are not shown to match what the package installed.
REVIEW_CLASSES = ('custom', 'modified', 'unverifiable', 'unknown')
MAX_ENTRIES = 256
TEMPLATE_PACKAGE = 'autofs'
TEMPLATE_VERSIONS = ('5.1.9-1ubuntu4', '5.1.9-1ubuntu4.1')
# SHA-256 of /usr/share/autofs/conffiles/<file> in both autofs builds above, extracted natively from the .deb
# files. postinst installs each template at the /etc path it is keyed by.
TEMPLATES = {
    MASTER: ('/usr/share/autofs/conffiles/auto.master',
             'ea85e0f7f048088624fe42f3a05db890a948bf62a19338dfbfe7b315d138df99'),
    CONF: ('/usr/share/autofs/conffiles/autofs.conf',
           'ab962aa4a89c3da6ed800dd4d17938908b54d5f3ad0b7681545a485223f873e5'),
    ENVIRONMENT: ('/usr/share/autofs/conffiles/default/autofs',
                  '82512be695ade8cbf7883264d70b1f8f3a9f758a66ea9a78b855741930b290ef'),
}
_ROLES = {MASTER: 'master_map', CONF: 'autofs_conf', ENVIRONMENT: 'environment_file'}


def autofs_path(path: Any) -> bool:
    """True for ``/etc/auto.master``, ``/etc/autofs.conf`` and ``/etc/default/autofs``."""
    return isinstance(path, str) and path in PATHS


def evaluate(files: Any, search: Any, packages: Any) -> dict[str, Any]:
    """Classify each observed autofs file.

    ``files``: ``[{'path', 'sha256', 'md5'}]`` for the files observed on the target (the inventory's own digests
    of the same bytes). ``search``: ``{'stdout', 'stderr', 'returncode'}`` from ``dpkg-query -S -- <paths>``.
    ``packages``: ``{'stdout', 'returncode'}`` from ``dpkg-query -W`` for every owner that search reported, or
    ``None`` when no path had an owner. Each record carries ``autofs_file``: ``master_map``, ``autofs_conf`` or
    ``environment_file``. A record recognised as the package's ucf template also carries ``generated_by``."""
    result = dpkg_provenance.evaluate(
        files, search, packages, schema=SCHEMA, contract_version=CONTRACT_VERSION, max_files=len(PATHS),
        accepts_path=autofs_path, label='autofs', role_key='autofs_file', describe=_ROLES.__getitem__)
    if not result['records']:
        return result
    observed = {item['path']: item['sha256'] for item in files}
    for record in result['records']:
        # Only a complete, undiverted query that found no owner reaches custom/no_owning_package.
        if record['provenance'] != 'custom' or record['basis'] != 'no_owning_package':
            continue
        template, digest = TEMPLATES[record['path']]
        if observed.get(record['path']) == digest:
            record.update(provenance='unverifiable', basis='maintainer_script_template', verification='none')
            record['generated_by'] = {'package': TEMPLATE_PACKAGE, 'script': 'postinst', 'tool': 'ucf',
                                      'template': template, 'versions': list(TEMPLATE_VERSIONS)}
            record['gaps'].append({'code': 'template_digest_pinned',
                                   'detail': ('The bytes equal the autofs postinst ucf template pinned for this path; '
                                              'the digest is not from an authenticated vendor artifact.')})
        else:
            record['gaps'].append({'code': 'ucf_managed_path',
                                   'detail': ('autofs postinst installs this path through ucf. Bytes that match no '
                                              'pinned template may be an edited template or one from an unlisted '
                                              'autofs version.')})
    return result


def _gap(gaps: list[dict[str, Any]], code: str, detail: str, path: str | None = None) -> None:
    item: dict[str, Any] = {'code': code, 'detail': detail}
    if path is not None:
        item['path'] = path
    gaps.append(item)


def _file_origin(path: str, records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if path == RPM_ENVIRONMENT:
        return {'file_provenance': 'unknown', 'file_basis': 'rpm_family_not_classified'}
    record = records.get(path)
    provenance_class = record.get('provenance') if record else None
    if provenance_class not in startup_provenance.CLASSES:
        return {'file_provenance': 'unknown', 'file_basis': 'no_provenance_record'}
    return {'file_provenance': provenance_class, 'file_basis': record.get('basis')}


def view_origins(view: Any, provenance: Any) -> dict[str, Any]:
    """Attach file provenance to a Startup Files ``autofs_view`` result.

    ``files`` lists every file automount reads that the view shows present: ``/etc/autofs.conf`` and the
    selected service environment file when they exist, and ``/etc/auto.master`` unless automount selects
    another master map (whose provenance is then a gap). Each carries ``role``,
    ``file_provenance`` and ``file_basis``. A file whose presence was not observed is a gap.

    ``selection`` gives the selection ``source`` and ``decided_by``: the file whose setting chose the master
    map, or ``None`` for automount's built-in default or an undetermined selection.

    ``entries`` gives each master-map entry with ``defined_in`` (the master map) and that file's provenance.
    The view lists entries only from ``/etc/auto.master``, which is either the selected map or the assumed
    default of an undetermined selection (``assumed`` is then true).

    ``review`` lists the files and entry mount points whose defining file's class is in ``REVIEW_CLASSES``, and
    ``review.required`` is true when either list is non-empty.

    ``complete`` is evidence coverage: true only when the provenance input is complete, the selection is
    determined, and every read file was observed and has a provenance record. Review is reported separately:
    a complete result can still require review (stock ucf templates are ``unverifiable``, edited files
    ``custom``), and ``complete`` never means the files are stock or safe."""
    result: dict[str, Any] = {'schema': SCHEMA, 'contract_version': CONTRACT_VERSION, 'files': [],
                              'selection': None, 'entries': [], 'review': {'required': False, 'files': [], 'entries': []},
                              'complete': False, 'gaps': [], 'safety': 'not_assessed',
                              'authorizes_response': False}
    gaps = result['gaps']
    selection = view.get('selection') if isinstance(view, dict) else None
    entries = view.get('entries') if isinstance(view, dict) else None
    if (not isinstance(selection, dict) or not isinstance(entries, list) or len(entries) > MAX_ENTRIES
            or not isinstance(selection.get('sources'), list)):
        _gap(gaps, 'malformed_view', 'The autofs view has no selection or entries list.')
        return result
    records: dict[str, dict[str, Any]] = {}
    provenance_complete = False
    if isinstance(provenance, dict) and provenance.get('schema') == SCHEMA and isinstance(provenance.get('records'), list):
        provenance_complete = provenance.get('complete') is True
        for record in provenance['records']:
            if isinstance(record, dict) and isinstance(record.get('path'), str):
                records.setdefault(record['path'], record)
    else:
        _gap(gaps, 'malformed_provenance', 'No autofs provenance result was supplied.')
    states: dict[str, Any] = {}
    for source in selection['sources']:
        if not isinstance(source, dict) or not isinstance(source.get('path'), str):
            _gap(gaps, 'malformed_view', 'A selection source is malformed.')
            return result
        states[source['path']] = source.get('state')
    environment = selection.get('environment_path')
    if environment not in (ENVIRONMENT, RPM_ENVIRONMENT):
        _gap(gaps, 'malformed_view', 'The selection names no autofs service environment file.')
        return result
    observed_all = True
    classified_all = True
    read: list[tuple[str, str]] = []
    for path, role in ((CONF, 'autofs_conf'), (environment, 'environment_file')):
        state = states.get(path)
        if state == 'absent':
            continue
        if state in (None, 'not_in_scope'):
            observed_all = False
            _gap(gaps, 'file_not_observed', 'Whether automount reads this file was not observed.', path)
            continue
        read.append((path, role))
    reads_master = selection.get('reads_auto_master')
    if reads_master is False:
        # automount reads another master map, which the view does not observe, so its origin is not classified.
        classified_all = False
        _gap(gaps, 'selected_master_not_classified', 'automount reads a master map other than /etc/auto.master; its provenance is not classified.')
    else:
        read.append((MASTER, 'master_map'))
    for path, role in read:
        origin = {'path': path, 'role': role, **_file_origin(path, records)}
        if origin['file_provenance'] == 'unknown':
            classified_all = False
        if origin['file_provenance'] in REVIEW_CLASSES:
            result['review']['files'].append(path)
        result['files'].append(origin)
    by_path = {item['path']: item for item in result['files']}
    complete_selection = selection.get('complete') is True
    source = selection.get('source') if complete_selection else 'undetermined'
    decided_by = CONF if source == 'autofs.conf' else None
    result['selection'] = {'source': source, 'decided_by': decided_by,
                           'file_provenance': by_path[decided_by]['file_provenance'] if decided_by in by_path else None,
                           'reads_auto_master': reads_master}
    if decided_by is not None and decided_by not in by_path:
        classified_all = False
        _gap(gaps, 'selection_file_not_read', 'The file that chose the master map is not among the observed files.', decided_by)
    if not complete_selection:
        _gap(gaps, 'selection_undetermined', 'The master-map selection is undetermined, so entries come from the assumed default.')
    master = by_path.get(MASTER)
    if master is None and entries:
        _gap(gaps, 'malformed_view', 'The view lists master-map entries for a master map automount does not read.')
        return result
    for entry in entries:
        if not isinstance(entry, dict):
            _gap(gaps, 'malformed_view', 'A master-map entry is malformed.')
            return result
        mount_point = entry.get('mount_point')
        result['entries'].append({'mount_point': mount_point, 'map': entry.get('map'), 'defined_in': MASTER,
                                  'assumed': not complete_selection,
                                  'file_provenance': master['file_provenance'], 'file_basis': master['file_basis']})
        if master['file_provenance'] in REVIEW_CLASSES:
            result['review']['entries'].append(mount_point)
    result['review']['required'] = bool(result['review']['files'] or result['review']['entries'])
    if not classified_all:
        _gap(gaps, 'file_unclassified', 'A file automount reads has no complete provenance record.')
    result['complete'] = provenance_complete and complete_selection and observed_all and classified_all
    return result
