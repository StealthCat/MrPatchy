"""#2782: the AI controls preview shows the daily-cap headroom the proposed controls would leave.

The preview evaluates the same read-only ledger total that admission uses with the
proposed mode, cap and timezone, so an administrator sees before saving when a lower
cap or a different reset timezone leaves no headroom.
"""
from decimal import Decimal

from sqlalchemy import func, select

from app import ai_budget, ai_control_preview
from app.db import Audit, Session, Setting
from tests.test_ai_daily_cap_billable_paths import NOW, RESET, clock, configure  # noqa: F401  (fixture)

UTC_RESET_BEFORE = RESET - 86400  # 2026-10-31T00:00:00Z, the UTC reset that already happened


def entry(identifier, amount, *, created, reset, status='reserved', actual=None):
    return ai_budget.BudgetEntry(
        id=identifier, run_id='', created=created, updated=created, reset_at=reset, timezone='UTC',
        model='m', status=status, reservation_usd=Decimal(amount), actual_usd=actual,
        pricing_version='catalog-test', pricing_source='https://pricing.example.test/')


def seed(*rows):
    with Session() as session:
        session.add_all(rows)
        session.commit()


def preview(admin, **controls):
    response = admin.post('/api/settings/ai/preview', json=controls)
    assert response.status_code == 200, response.text
    return response.json()


def set_mode(mode):
    with Session() as session:
        row = session.get(Setting, 'config')
        row.value = dict(row.value) | {'ai_control_mode': mode}
        session.commit()


def test_lower_cap_reports_no_headroom_after_saving(admin, clock):
    configure(1.00)
    seed(entry('current', '0.40', created=NOW - 1800, reset=RESET))
    after = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=0.30)['budget_after']
    assert after['cap_usd'] == '0.3' and after['counted_usd'] == '0.4'
    assert after['remaining_usd'] == '0' and after['exhausted'] is True
    assert after['remaining_change_usd'] == '-0.6'
    assert after['next_reset'] == RESET
    assert 'Estimates are not provider invoices' in after['note']


def test_higher_cap_reports_the_added_headroom(admin, clock):
    configure(1.00)
    seed(entry('settled', '0.90', created=NOW - 60, reset=RESET, status='settled', actual=Decimal('0.25')))
    after = preview(admin, ai_control_mode='rate_and_daily', ai_daily_cap_usd=2)['budget_after']
    # A settled call counts its reconciled cost, not its reservation, as admission does.
    assert after['counted_usd'] == '0.25' and after['remaining_usd'] == '1.75'
    assert after['exhausted'] is False and after['remaining_change_usd'] == '1'


def test_timezone_change_counts_spend_inside_the_proposed_window(admin, clock):
    configure(1.00)
    # Made at 22:00Z on 30 Oct: its UTC window reset at midnight, so the saved controls no longer count it.
    seed(entry('earlier', '0.50', created=NOW - 3 * 3600, reset=UTC_RESET_BEFORE),
         entry('current', '0.25', created=NOW - 600, reset=RESET))
    assert preview(admin, ai_daily_cap_usd=1)['budget_after']['counted_usd'] == '0.25'
    # The Los Angeles window began at 07:00Z on 30 Oct, so the earlier call counts again after saving.
    after = preview(admin, ai_budget_timezone='America/Los_Angeles')['budget_after']
    assert after['counted_usd'] == '0.75' and after['remaining_usd'] == '0.25'
    assert after['remaining_change_usd'] == '-0.5'
    assert after['next_reset'] == ai_budget._window(NOW, 'America/Los_Angeles')[1]


def test_uncapped_proposal_is_null_and_uncapped_saved_controls_have_no_change(admin, clock):
    configure(1.00)
    seed(entry('current', '0.40', created=NOW - 1800, reset=RESET))
    assert preview(admin, ai_control_mode='rate')['budget_after'] is None
    assert preview(admin, ai_control_mode='unthrottled')['budget_after'] is None
    set_mode('rate')
    after = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1)['budget_after']
    assert after['remaining_usd'] == '0.6' and after['remaining_change_usd'] is None


def test_preview_is_read_only(admin, clock):
    configure(1.00)
    seed(entry('current', '0.40', created=NOW - 1800, reset=RESET))

    def snapshot():
        with Session() as session:
            ledger = sorted(session.execute(select(ai_budget.BudgetEntry.id, ai_budget.BudgetEntry.status,
                                                   ai_budget.BudgetEntry.reservation_usd)).all())
            return (session.get(Setting, 'config').value, ledger,
                    # Every request writes its own access record; nothing else may be audited.
                    session.scalar(select(func.count()).select_from(Audit).where(Audit.action != 'request')))

    before = snapshot()
    preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=0.1, ai_budget_timezone='Asia/Tokyo')
    assert snapshot() == before


def test_helper_matches_the_admission_total(admin, clock):
    configure(1.00)
    seed(entry('current', '0.40', created=NOW - 1800, reset=RESET))
    with Session() as session:
        stored = ai_budget.config(session)
        after = ai_control_preview.budget_after(session, stored, {'ai_daily_cap_usd': 0.5}, NOW)
        proposed = dict(stored) | {'ai_daily_cap_usd': 0.5}
        assert after['remaining_usd'] == ai_budget.status(session, NOW, settings=proposed)['remaining_usd'] == '0.1'


def test_preview_requires_an_administrator(client):
    assert client.post('/api/settings/ai/preview', json={}).status_code in (401, 403)
