"""#1375 increment 8: package provenance of the autofs master map and its selection files.

Captured natively on Ubuntu 24.04 (dpkg 1.22.6) with autofs 5.1.9-1ubuntu4.1 installed from noble-updates.
The fixture files under ``tests/fixtures/autofs_5.1.9-1ubuntu4.1`` are ``/usr/share/autofs/conffiles/{auto.master,
autofs.conf,default/autofs}`` extracted from the .deb; a fresh install left ``/etc/auto.master``,
``/etc/autofs.conf`` and ``/etc/default/autofs`` byte-for-byte equal to them. ``dpkg-query -S`` found no owner
for any of the three. The diversion case ran ``dpkg-divert --local --no-rename --divert /etc/auto.master.distrib
/etc/auto.master``.
"""
import hashlib
from pathlib import Path

import pytest

from app import autofs_provenance as ap
from app import dpkg_provenance, persistence, startup_inventory, startup_provenance
from target import agent

FIXTURES = Path(__file__).parent / 'fixtures' / 'autofs_5.1.9-1ubuntu4.1'
MASTER, CONF, ENV, RPM_ENV = ap.MASTER, ap.CONF, ap.ENVIRONMENT, ap.RPM_ENVIRONMENT
STOCK = {MASTER: (FIXTURES / 'auto.master').read_bytes(), CONF: (FIXTURES / 'autofs.conf').read_bytes(),
         ENV: (FIXTURES / 'default_autofs').read_bytes()}
NO_PATH = 'dpkg-query: no path found matching pattern {}\n'
SEARCH = {'stdout': '', 'stderr': ''.join(NO_PATH.format(p) for p in (MASTER, CONF, ENV)), 'returncode': 1}
# Native: the diverted, unowned path prints only the diversion lines; stderr names the other two paths.
SEARCH_DIVERTED = {'stdout': 'local diversion from: /etc/auto.master\nlocal diversion to: /etc/auto.master.distrib\n',
                   'stderr': NO_PATH.format(CONF) + NO_PATH.format(ENV), 'returncode': 1}
EDITED_CONF = STOCK[CONF].replace(b'\nmaster_map_name = /etc/auto.master\n', b'\nmaster_map_name = /etc/auto.custom\n')
EDITED_MASTER = STOCK[MASTER] + b'/srv program:/usr/local/sbin/srv-map\n'


def digests(path, data):
    return {'path': path, 'sha256': hashlib.sha256(data).hexdigest(), 'md5': hashlib.md5(data).hexdigest()}


def files(**overrides):
    data = {**STOCK, **{path: value for path, value in overrides.items()}}
    return [digests(path, data[path]) for path in (MASTER, CONF, ENV) if data[path] is not None]


def by_path(result):
    return {record['path']: record for record in result['records']}


# --- evaluate ---------------------------------------------------------------------------------------------

def test_pinned_digests_are_the_native_template_bytes():
    for path, (template, digest) in ap.TEMPLATES.items():
        assert hashlib.sha256(STOCK[path]).hexdigest() == digest
        assert template.startswith('/usr/share/autofs/conffiles/')
    assert ap.TEMPLATES[ENV][0].endswith('/default/autofs')


def test_stock_ucf_files_are_maintainer_templates_not_custom():
    result = ap.evaluate(files(), SEARCH, None)
    # complete is query coverage. The per-record template_digest_pinned gap limits the class, not coverage.
    assert result['complete'] is True and result['gaps'] == []
    assert result['authorizes_response'] is False and result['safety'] == 'not_assessed'
    for path, record in by_path(result).items():
        assert record['provenance'] == 'unverifiable' and record['basis'] == 'maintainer_script_template'
        assert record['verification'] == 'none' and record['owner'] is None
        assert record['generated_by'] == {'package': 'autofs', 'script': 'postinst', 'tool': 'ucf',
                                          'template': ap.TEMPLATES[path][0], 'versions': ['5.1.9-1ubuntu4', '5.1.9-1ubuntu4.1']}
        assert 'template_digest_pinned' in {g['code'] for g in record['gaps']}
    assert {r['autofs_file'] for r in result['records']} == {'master_map', 'autofs_conf', 'environment_file'}


def test_plain_dpkg_ownership_would_call_every_stock_file_custom():
    """The cause: without the template rule the shared reducer has nothing but 'no owner'."""
    plain = dpkg_provenance.evaluate(files(), SEARCH, None, schema=ap.SCHEMA, contract_version=1, max_files=3,
                                     accepts_path=ap.autofs_path, label='autofs', role_key='autofs_file',
                                     describe=lambda path: path)
    assert {r['provenance'] for r in plain['records']} == {'custom'}


def test_edited_files_stay_custom_with_a_ucf_gap():
    result = ap.evaluate(files(**{CONF: EDITED_CONF, MASTER: EDITED_MASTER}), SEARCH, None)
    records = by_path(result)
    # Coverage is complete even though the edited files need review; the ucf gap is on each record.
    assert result['complete'] is True and result['gaps'] == []
    for path in (CONF, MASTER):
        assert records[path]['provenance'] == 'custom' and records[path]['basis'] == 'no_owning_package'
        assert 'generated_by' not in records[path]
        assert 'ucf_managed_path' in {g['code'] for g in records[path]['gaps']}
    assert records[ENV]['basis'] == 'maintainer_script_template'


def test_template_bytes_at_another_path_are_not_a_template():
    swapped = [digests(MASTER, STOCK[ENV]), digests(ENV, STOCK[MASTER])]
    search = {'stdout': '', 'stderr': NO_PATH.format(MASTER) + NO_PATH.format(ENV), 'returncode': 1}
    records = by_path(ap.evaluate(swapped, search, None))
    assert {r['provenance'] for r in records.values()} == {'custom'}


def test_diverted_master_map_is_unknown_even_with_template_bytes():
    result = ap.evaluate(files(), SEARCH_DIVERTED, None)
    records = by_path(result)
    assert records[MASTER]['provenance'] == 'unknown' and 'generated_by' not in records[MASTER]
    assert records[CONF]['basis'] == 'maintainer_script_template'
    assert result['complete'] is False


@pytest.mark.parametrize('search', [
    {'stdout': '', 'stderr': '', 'returncode': 1},                       # status without the stderr that explains it
    {'stdout': '', 'stderr': SEARCH['stderr'], 'returncode': 0},          # stderr that the status contradicts
    {'stdout': 'garbage line\n', 'stderr': SEARCH['stderr'], 'returncode': 1},
    {'stdout': '', 'stderr': SEARCH['stderr'], 'returncode': True},
    None,
])
def test_incomplete_or_malformed_search_never_yields_a_template(search):
    result = ap.evaluate(files(), search, None)
    assert result['complete'] is False
    assert all(r['provenance'] == 'unknown' and 'generated_by' not in r for r in result['records'])


def test_a_package_owned_path_uses_the_dpkg_conffile_digest():
    """If a future build makes the file a dpkg conffile, the shared reducer classifies it, not the template rule."""
    md5 = hashlib.md5(STOCK[CONF]).hexdigest()
    search = {'stdout': 'autofs: /etc/autofs.conf\n', 'stderr': NO_PATH.format(MASTER) + NO_PATH.format(ENV), 'returncode': 1}
    packages = {'stdout': f'autofs\t5.1.9-1ubuntu5\n /etc/autofs.conf {md5}\n', 'returncode': 0}
    record = by_path(ap.evaluate(files(), search, packages))[CONF]
    assert record['provenance'] == 'unverifiable' and record['basis'] == 'package_db_digest_match'
    assert 'generated_by' not in record


@pytest.mark.parametrize('bad', [
    [{'path': RPM_ENV, 'sha256': 'a' * 64, 'md5': 'b' * 32}],
    [{'path': '/etc/auto.misc', 'sha256': 'a' * 64, 'md5': 'b' * 32}],
    [{'path': MASTER, 'sha256': 'A' * 64, 'md5': 'b' * 32}],
    [digests(MASTER, b'x'), digests(MASTER, b'y')],
    [],
    'not a list',
])
def test_foreign_or_malformed_files_are_refused(bad):
    result = ap.evaluate(bad, SEARCH, None)
    assert result['records'] == [] and result['complete'] is False
    assert result['gaps'][0]['code'] == 'malformed_files'


# --- view_origins over the real agent reduction and Startup Files view -------------------------------------

def row(path, data, **extra):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(data), 'mtime_ns': 1,
            'sha256': hashlib.sha256(data).hexdigest(), **extra}


def master_row(data):
    report = agent.parse_autofs_master(data)
    return row(MASTER, data, autofs=report)


def config_row(path, data):
    report = agent.reduce_autofs_config(data, path != CONF)
    persistence.validate_autofs_config(report, path)
    return row(path, data, autofs_config=report)


def autofs_view(master=STOCK[MASTER], conf=STOCK[CONF], env=STOCK[ENV], env_path=ENV, family='debian', scope=None):
    entries = [master_row(master)]
    if conf is not None:
        entries.append(config_row(CONF, conf))
    if env is not None:
        entries.append(config_row(env_path, env))
    scope = list(scope or (MASTER, CONF, ENV, RPM_ENV))
    present = {e['path'] for e in entries}
    inventory = {'scope': scope, 'entries': entries, 'gaps': [], 'skipped': 0, 'state': 'collected',
                 'missing_roots': [p for p in scope if p not in present]}
    return startup_inventory.autofs_view(entries[0], inventory, family)


def search_for(observed, diverted=False):
    stdout = SEARCH_DIVERTED['stdout'] if diverted else ''
    unowned = [f['path'] for f in observed if not (diverted and f['path'] == MASTER)]
    return {'stdout': stdout, 'stderr': ''.join(NO_PATH.format(p) for p in unowned), 'returncode': 1}


def provenance(diverted=False, **overrides):
    observed = files(**overrides)
    return ap.evaluate(observed, search_for(observed, diverted), None)


def test_stock_install_selection_and_entries_are_maintainer_templates():
    view = autofs_view()
    origins = ap.view_origins(view, provenance())
    assert view['selection']['source'] == 'autofs.conf' and view['selection']['reads_auto_master'] is True
    assert origins['selection'] == {'source': 'autofs.conf', 'decided_by': CONF,
                                    'file_provenance': 'unverifiable', 'reads_auto_master': True}
    assert [(f['path'], f['role'], f['file_basis']) for f in origins['files']] == [
        (CONF, 'autofs_conf', 'maintainer_script_template'), (ENV, 'environment_file', 'maintainer_script_template'),
        (MASTER, 'master_map', 'maintainer_script_template')]
    # The stock master map holds only +dir: and +auto.master includes, which the view reports as gaps.
    assert view['entries'] == [] and origins['entries'] == []
    # unverifiable is a review class: a pinned template digest is never an authenticated default.
    assert origins['review'] == {'required': True, 'files': [CONF, ENV, MASTER], 'entries': []}
    # Coverage is complete, yet review is required: complete never means stock or approved.
    assert origins['complete'] is True and origins['gaps'] == []
    assert origins['authorizes_response'] is False and origins['safety'] == 'not_assessed'


def test_an_entry_added_to_the_master_map_is_reviewed_as_custom():
    view = autofs_view(master=EDITED_MASTER)
    origins = ap.view_origins(view, provenance(**{MASTER: EDITED_MASTER}))
    srv = [e for e in origins['entries'] if e['mount_point'] == '/srv']
    assert srv and srv[0]['file_provenance'] == 'custom' and srv[0]['map'] == '/usr/local/sbin/srv-map'
    assert '/srv' in origins['review']['entries'] and srv[0]['defined_in'] == MASTER and srv[0]['assumed'] is False
    assert {f['path']: f['file_provenance'] for f in origins['files']}[MASTER] == 'custom'
    assert origins['review']['required'] is True and MASTER in origins['review']['files']
    assert origins['complete'] is True and origins['gaps'] == []


def test_selection_from_an_edited_autofs_conf_names_that_file():
    view = autofs_view(conf=EDITED_CONF)
    origins = ap.view_origins(view, provenance(**{CONF: EDITED_CONF}))
    assert view['selection']['effective_name'] == '/etc/auto.custom'
    assert origins['selection'] == {'source': 'autofs.conf', 'decided_by': CONF, 'file_provenance': 'custom',
                                    'reads_auto_master': False}
    # automount no longer reads /etc/auto.master, so it is neither listed nor needed; the selected map is a gap.
    assert MASTER not in [f['path'] for f in origins['files']] and origins['entries'] == []
    assert 'selected_master_not_classified' in {g['code'] for g in origins['gaps']}
    assert origins['complete'] is False


def test_absent_configuration_files_leave_the_built_in_default():
    view = autofs_view(conf=None, env=None)
    origins = ap.view_origins(view, provenance(**{CONF: None, ENV: None}))
    assert origins['selection']['source'] == 'default' and origins['selection']['decided_by'] is None
    assert [f['path'] for f in origins['files']] == [MASTER]
    assert origins['review'] == {'required': True, 'files': [MASTER], 'entries': []}
    assert origins['complete'] is True


def test_a_file_without_a_provenance_record_is_unknown_and_incomplete():
    view = autofs_view()
    origins = ap.view_origins(view, provenance(**{ENV: None}))
    env = {f['path']: f for f in origins['files']}[ENV]
    assert env['file_provenance'] == 'unknown' and env['file_basis'] == 'no_provenance_record'
    assert ENV in origins['review']['files'] and origins['review']['required'] is True
    assert origins['complete'] is False
    assert 'file_unclassified' in {g['code'] for g in origins['gaps']}


def test_rpm_family_environment_file_is_not_classified():
    view = autofs_view(env_path=RPM_ENV, family='rpm')
    origins = ap.view_origins(view, provenance(**{ENV: None}))
    rpm = {f['path']: f for f in origins['files']}[RPM_ENV]
    assert rpm['file_provenance'] == 'unknown' and rpm['file_basis'] == 'rpm_family_not_classified'
    assert origins['complete'] is False


def test_undetermined_selection_marks_entries_assumed_and_incomplete():
    # The environment file is out of the inventory's scope, so the selection is undetermined.
    view = autofs_view(master=EDITED_MASTER, env=None, scope=(MASTER, CONF))
    assert view['selection']['complete'] is False
    origins = ap.view_origins(view, provenance(**{MASTER: EDITED_MASTER, ENV: None}))
    assert origins['selection']['source'] == 'undetermined' and origins['selection']['decided_by'] is None
    assert origins['entries'] and all(e['assumed'] is True for e in origins['entries'])
    codes = {g['code'] for g in origins['gaps']}
    assert {'selection_undetermined', 'file_not_observed'} <= codes and origins['complete'] is False


def test_diverted_master_map_entries_are_unknown_and_reviewed():
    view = autofs_view(master=EDITED_MASTER)
    origins = ap.view_origins(view, provenance(diverted=True, **{MASTER: EDITED_MASTER}))
    assert {e['file_provenance'] for e in origins['entries']} == {'unknown'}
    assert '/srv' in origins['review']['entries'] and origins['complete'] is False


@pytest.mark.parametrize('view', [None, {}, {'selection': {}, 'entries': []}, {'selection': {'sources': []}, 'entries': 'x'},
                                  {'selection': {'sources': [], 'environment_path': '/etc/other'}, 'entries': []},
                                  {'selection': {'sources': ['x'], 'environment_path': ENV}, 'entries': []}])
def test_malformed_views_fail_closed(view):
    origins = ap.view_origins(view, provenance())
    assert origins['complete'] is False and origins['entries'] == []
    assert origins['gaps'][-1]['code'] == 'malformed_view'


@pytest.mark.parametrize('bad', [None, {}, {'schema': 'mrpatchy.lvm_provenance.v1', 'records': [], 'complete': True}])
def test_foreign_or_missing_provenance_is_incomplete(bad):
    origins = ap.view_origins(autofs_view(), bad)
    assert origins['complete'] is False
    assert {f['file_provenance'] for f in origins['files']} == {'unknown'}
    assert 'malformed_provenance' in {g['code'] for g in origins['gaps']}


def test_classes_are_the_shared_startup_provenance_classes():
    assert set(ap.REVIEW_CLASSES) <= set(startup_provenance.CLASSES)


def test_review_is_not_required_when_every_read_file_is_package_verified():
    """review.required follows the review lists alone; complete follows coverage alone."""
    view = autofs_view()
    records = [{'path': path, 'provenance': 'verified_default', 'basis': 'dpkg_conffile_md5'}
               for path in (CONF, ENV, MASTER)]
    origins = ap.view_origins(view, {'schema': ap.SCHEMA, 'records': records, 'complete': True})
    assert origins['review'] == {'required': False, 'files': [], 'entries': []}
    assert origins['complete'] is True and origins['gaps'] == []
    # Incomplete package evidence makes the result incomplete without inventing a review item.
    partial = ap.view_origins(view, {'schema': ap.SCHEMA, 'records': records, 'complete': False})
    assert partial['complete'] is False and partial['review']['required'] is False


@pytest.mark.parametrize('bad', [None, {}])
def test_a_malformed_view_is_incomplete_and_lists_nothing_for_review(bad):
    origins = ap.view_origins(bad, provenance())
    assert origins['complete'] is False and origins['review'] == {'required': False, 'files': [], 'entries': []}
    assert 'malformed_view' in {g['code'] for g in origins['gaps']}
