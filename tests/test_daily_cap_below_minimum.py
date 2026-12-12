"""A daily cap below the smallest paid call is an indefinite gate, not a reset wait (#2737)."""
from app import ai_control_status, operations
from app.db import Session
from tests.test_ai_control_status import priced_catalog
from tests.test_budget_headroom_notifications import DAY, MODEL, configure, event, ledger, revision


def test_snapshot_reports_a_cap_below_the_smallest_call_as_indefinite(admin):
    configure(cap='0.01')
    with Session() as session:
        result = ai_control_status.snapshot(session, DAY + 120)
    assert not result['can_start_now'] and result['next_start_at'] is None
    [blocker] = result['blockers']
    assert blocker['code'] == 'daily_cap_below_minimum'
    assert blocker['next_at'] is None and blocker['recheck_at'] is None
    assert '$0.01' in blocker['message'] and '$0.08015' in blocker['message']
    assert 'daily reset does not help' in blocker['message'] and MODEL not in blocker['message']


def test_snapshot_api_reports_the_gate(admin, monkeypatch):
    # The endpoint prices at the wall clock; keep the bundled catalog valid for it.
    priced_catalog(monkeypatch)
    configure(cap='0.01')
    response = admin.get('/api/settings/ai-control-status')
    assert response.status_code == 200
    assert [item['code'] for item in response.json()['blockers']] == ['daily_cap_below_minimum']


def test_snapshot_keeps_its_gates_when_the_cap_fits_one_call(admin):
    # Only the remaining headroom is below the floor: the reset does help, so no indefinite gate.
    configure(cap='0.1')
    ledger('0.05')
    with Session() as session:
        result = ai_control_status.snapshot(session, DAY + 120)
    assert result['can_start_now'] and result['blockers'] == []


def test_snapshot_leaves_unpriced_and_uncapped_configurations_to_their_own_gates(admin):
    configure(cap='0.01', model='private-model')
    with Session() as session:
        codes = [item['code'] for item in ai_control_status.snapshot(session, DAY + 120)['blockers']]
    assert codes == ['pricing']
    for mode in ('rate', 'unthrottled'):
        configure(cap='0.01', mode=mode)
        with Session() as session:
            codes = [item['code'] for item in ai_control_status.snapshot(session, DAY + 120)['blockers']]
        assert 'daily_cap_below_minimum' not in codes
    configure(cap='0.01', enabled=False)
    with Session() as session:
        codes = [item['code'] for item in ai_control_status.snapshot(session, DAY + 120)['blockers']]
    assert codes == ['disabled']


def test_notice_says_the_reset_does_not_help_and_is_not_republished_each_window(admin):
    configure(cap='0.01')
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        item = event(session);current = revision(session, item)
        assert current.lifecycle == 'active' and current.severity == 'medium'
        assert 'cap of $0.01 (UTC day) is smaller than the smallest conservative reservation of $0.08015' in current.reason
        assert 'can be admitted in any window' in current.reason and 'daily reset does not help' in current.reason
        assert 'until the reset' not in current.reason and 'not discarded' in current.reason
        assert MODEL not in current.reason
        first = (item.revision, current.subject_revision)
    # The next window keeps the same unread notice instead of promising a new reset.
    operations.collect_alerts(DAY + 86400 + 120)
    with Session() as session:
        item = event(session)
        assert (item.revision, revision(session, item).subject_revision) == first
    # Raising the cap above the floor resolves it.
    configure(cap='1')
    operations.collect_alerts(DAY + 86400 + 180)
    with Session() as session:
        assert revision(session, event(session)).lifecycle == 'resolved'


def test_remaining_headroom_below_the_floor_keeps_the_reset_wording(admin):
    configure(cap='0.1')
    ledger('0.05')
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        reason = revision(session, event(session)).reason
    assert 'Only $0.05 of the shared daily AI spend cap of $0.1 (UTC day) remains' in reason
    assert 'until the reset at 2026-11-01T00:00:00Z' in reason and 'any window' not in reason
