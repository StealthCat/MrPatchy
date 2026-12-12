"""The verified running manager release feeds the systemd specifier gate (#702)."""
import pytest

from app import persistence, startup_inventory, systemd_specifier_gate, systemd_units


def inventory(**extra):
    source = {
        'scope': ['/etc/systemd/system'], 'entries': [], 'entries_examined': 0,
        'state': 'collected', 'skipped': 0, 'gaps': [], 'missing_roots': [], **extra,
    }
    persistence.validate(source)
    return source


# A template unit using a release-gated specifier (%E, systemd 239) and an always-supported one (%i).
UNIT = '[Service]\nExecStart=/usr/bin/demo --conf %E/demo-%i.conf\n'
OBSERVATIONS = [
    {'path': '/etc/systemd/system/demo@.service', 'kind': 'file', 'text': UNIT},
    {'path': '/etc/systemd/system/multi-user.target.wants', 'kind': 'dir'},
    {'path': '/etc/systemd/system/multi-user.target.wants/demo@a.service', 'kind': 'symlink',
     'target': '/etc/systemd/system/demo@.service'},
]


def resolved_exec(gate):
    result = systemd_units.resolve(OBSERVATIONS, ['/etc/systemd/system'], systemd_version=gate['systemd_version'])
    unit = next(u for u in result['units'] if u['name'] == 'demo@a.service')
    return unit['expanded']['Service']['ExecStart'], result


@pytest.mark.parametrize(('release', 'withheld'), [
    (255, []),
    (240, []),
    (239, ['G', 'g']),
    (236, ['E', 'G', 'J', 'g', 'j']),
    (229, ['C', 'E', 'G', 'J', 'L', 'S', 'g', 'j']),
    (219, ['C', 'E', 'G', 'J', 'L', 'S', 'U', 'g', 'h', 'j', 's', 'u']),
])
def test_running_release_is_applied_and_lists_withheld_specifiers(release, withheld):
    gate = systemd_specifier_gate.gate(inventory(systemd_manager={'state': 'observed', 'release': release}))
    assert gate == {'state': 'applied', 'systemd_version': release, 'source': 'running_manager',
                    'withheld': withheld, 'reason': None, 'authorizes_response': False}


def test_installed_release_never_stands_in_for_the_running_manager():
    """After an upgrade the client is newer than PID 1; only PID 1's release gates expansion."""
    gate = systemd_specifier_gate.gate(inventory(
        systemctl_release={'state': 'observed', 'release': 255},
        systemd_manager={'state': 'observed', 'release': 237}))
    assert gate['systemd_version'] == 237 and 'E' in gate['withheld']
    gate = systemd_specifier_gate.gate(inventory(systemctl_release={'state': 'observed', 'release': 255}))
    assert gate['state'] == 'not_applied' and gate['systemd_version'] is None


@pytest.mark.parametrize(('manager', 'reason'), [
    (None, 'running manager release not reported by this agent version'),
    ({'state': 'not_booted'}, 'not booted with systemd; no running manager'),
    ({'state': 'unavailable'}, 'running manager release unavailable'),
    ({'state': 'unrecognized'}, 'running manager version unrecognized'),
])
def test_without_an_observed_running_release_no_version_is_supplied(manager, reason):
    extra = {'systemctl_release': {'state': 'observed', 'release': 255}}
    if manager is not None:
        extra['systemd_manager'] = manager
    gate = systemd_specifier_gate.gate(inventory(**extra))
    assert gate == {'state': 'not_applied', 'systemd_version': None, 'source': None,
                    'withheld': [], 'reason': reason, 'authorizes_response': False}


@pytest.mark.parametrize('manager', [
    {'state': 'observed', 'release': True}, {'state': 'observed', 'release': 0},
    {'state': 'observed', 'release': 10000}, {'state': 'observed', 'release': '255'},
    {'state': 'observed'}, {'state': 'other'}, [], 'observed',
])
def test_malformed_manager_reports_never_supply_a_release(manager):
    gate = systemd_specifier_gate.gate({'systemd_manager': manager})
    assert gate['state'] == 'not_applied' and gate['systemd_version'] is None and gate['withheld'] == []


def test_gate_output_drives_resolve():
    """A release older than 239 keeps the %E value raw with a gap; the current release expands it."""
    old = systemd_specifier_gate.gate(inventory(systemd_manager={'state': 'observed', 'release': 237}))
    value, result = resolved_exec(old)
    assert value == ['/usr/bin/demo --conf %E/demo-%i.conf']  # a value holding a withheld specifier stays raw
    assert result['systemd_version'] == 237
    assert any(g['code'] == 'unexpanded_specifier' for g in result['gaps'])
    new = systemd_specifier_gate.gate(inventory(systemd_manager={'state': 'observed', 'release': 255}))
    value, result = resolved_exec(new)
    assert value == ['/usr/bin/demo --conf /etc/demo-a.conf']
    assert result['systemd_version'] == 255
    # No observed running release: resolve gets no version, exactly as before this change.
    absent = systemd_specifier_gate.gate(inventory())
    assert resolved_exec(absent)[1] == systemd_units.resolve(OBSERVATIONS, ['/etc/systemd/system'])


@pytest.mark.parametrize(('manager', 'expected'), [
    ({'state': 'observed', 'release': 255},
     'specifier gate: every version-dependent specifier is supported by this release'),
    ({'state': 'observed', 'release': 239}, 'specifier gate: %G %g stay unexpanded for release 239'),
    ({'state': 'not_booted'}, 'specifier gate not applied: no running manager release'),
    ({'state': 'unavailable'}, 'specifier gate not applied: no running manager release'),
    (None, 'specifier gate not applied: no running manager release'),
])
def test_coverage_row_states_the_gate(manager, expected):
    extra = {'systemctl_release': {'state': 'observed', 'release': 255}}
    if manager is not None:
        extra['systemd_manager'] = manager
    row = next(r for r in startup_inventory.catalog_rows(inventory(**extra)) if r['id'] == 'systemd_local')
    assert row['label'].endswith(expected)
