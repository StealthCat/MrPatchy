"""#2753: the AI controls preview reports work the current daily cap blocks.

Triage (#1003) and update scoring (#2730) block a call whose own reservation exceeds
the whole cap. Raising the cap does not unblock it, so the preview says how much is
blocked and how much would fit under the proposed controls. Scoring is blocked through
the real ``update_scores.run_one`` path. Triage blocks are written by the production
writer ``ai_retry.over_cap``, the same one the admission path uses.
"""
from decimal import Decimal

from sqlalchemy import func, select

from app import ai_cap_blocks, ai_policy, ai_retry, update_scores
from app.db import Audit, Behavior, Host, Session, Setting
from tests.test_ai_daily_cap_billable_paths import (
    clock,  # noqa: F401  (fixture)
    configure,
    refuse_transport,
    scoring_quote,
    seed_scoring,
)


def block_investigation(host_id, quote, cap, reason=None):
    with Session() as session:
        if not session.get(Host, host_id):
            session.add(Host(id=host_id, name=host_id, address='192.0.2.40', fingerprint='', state='online'))
        row = Behavior(id='subject-' + host_id + str(quote), host_id=host_id, evidence={'executable': '/srv/x'})
        session.add(row)
        session.flush()
        retry = ai_retry.over_cap(session, row, ai_retry.configuration(session), quote, cap)
        if reason is not None:
            retry.reason = reason
        session.commit()


def preview(admin, **controls):
    response = admin.post('/api/settings/ai/preview', json=controls)
    assert response.status_code == 200, response.text
    return response.json()


def test_quote_parser_reads_every_over_cap_format(admin):
    assert ai_cap_blocks.quote(ai_retry.over_cap.__doc__) is None
    with Session() as session:
        row = Behavior(id='parse', host_id='h', evidence={})
        retry = ai_retry.over_cap(session, row, 'sig', 0.5, 0.1)
        assert ai_cap_blocks.quote(retry.reason) == Decimal('0.5000')
        session.rollback()
    assert ai_cap_blocks.quote(update_scores.over_cap_explanation(1.25, 0.5)) == Decimal('1.2500')
    # The follow-up variant from #2741 (#2738) names a "required follow-up reservation".
    follow_up = ('The daily spend cap ($0.1000) is smaller than this investigation\'s required follow-up '
                 'reservation ($0.3000), so the follow-up can never be admitted and was not sent.')
    assert ai_cap_blocks.quote(follow_up) == Decimal('0.3000')
    assert ai_cap_blocks.quote('The provider rejected the API key.') is None
    assert ai_cap_blocks.quote('') is None and ai_cap_blocks.quote(None) is None


def test_preview_counts_blocked_investigations_against_the_proposed_cap(admin, clock):
    configure(0.10)
    block_investigation('cap-a', 0.50, 0.10)
    raised = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked']
    assert raised['investigations'] == {'blocked': 1, 'would_fit': 1, 'quote_unknown': 0}
    assert raised['update_scores'] == {'blocked': 0, 'would_fit': 0, 'quote_unknown': 0}
    assert raised['proposed_daily_cap_usd'] == '1.00'
    assert 'Saving does not unblock this work' in raised['note'] and 'Retry blocked investigations' in raised['note']

    small = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=0.2)['cap_blocked']
    assert small['investigations'] == {'blocked': 1, 'would_fit': 0, 'quote_unknown': 0}
    # The quote is rounded for display, so a cap equal to the shown $0.5000 does not prove a fit:
    # the real reservation could have been up to $0.50005.
    exact = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=0.5)['cap_blocked']
    assert exact['investigations'] == {'blocked': 1, 'would_fit': 0, 'quote_unknown': 0}
    above = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=0.51)['cap_blocked']
    assert above['investigations']['would_fit'] == 1

    # A mode with no daily cap fits everything; the rate mode is not capped.
    for mode in ('unthrottled', 'rate'):
        uncapped = preview(admin, ai_control_mode=mode)['cap_blocked']
        assert uncapped['investigations']['would_fit'] == 1 and uncapped['proposed_daily_cap_usd'] is None
    # The stored cap is used when only the mode is posted.
    same = preview(admin, ai_control_mode='rate_and_daily')['cap_blocked']
    assert same['investigations']['would_fit'] == 0 and same['proposed_daily_cap_usd'] == '0.10'


def test_rounded_quote_at_the_cap_boundary_never_counts_as_fitting(admin, clock):
    """A real $1.00004 reservation is above a $1.00 cap but is recorded as $1.0000."""
    configure(0.10)
    block_investigation('cap-round', 1.00004, 0.10)
    with Session() as session:
        reason = session.scalars(select(ai_retry.TriageRetry.reason)).one()
    assert '($1.0000)' in reason and ai_cap_blocks.quote(reason) == Decimal('1.0000')
    assert ai_cap_blocks.upper_bound(Decimal('1.0000')) == Decimal('1.00005')
    assert ai_cap_blocks._tally([reason], Decimal('1.00'), True) == {
        'blocked': 1, 'would_fit': 0, 'quote_unknown': 0}
    assert ai_cap_blocks._tally([reason], Decimal('1.00005'), True)['would_fit'] == 1
    assert ai_cap_blocks._tally([reason], Decimal('1.00'), False)['would_fit'] == 1

    at_cap = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked']
    assert at_cap['investigations'] == {'blocked': 1, 'would_fit': 0, 'quote_unknown': 0}
    scoring = update_scores.over_cap_explanation(1.00004, 0.5)
    assert ai_cap_blocks._tally([scoring], Decimal('1.00'), True)['would_fit'] == 0
    raised = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.01)['cap_blocked']
    assert raised['investigations'] == {'blocked': 1, 'would_fit': 1, 'quote_unknown': 0}


def test_preview_counts_update_scores_blocked_by_the_real_scoring_path(admin, clock, monkeypatch):
    quote = scoring_quote()
    configure(quote / 2)
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    with Session() as session:
        assert session.scalar(select(update_scores.UpdateScore.state)) == 'blocked'
    fits = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=float(quote) * 2)['cap_blocked']
    assert fits['update_scores'] == {'blocked': 1, 'would_fit': 1, 'quote_unknown': 0}
    assert fits['investigations']['blocked'] == 0
    short = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=float(quote) * 0.9)['cap_blocked']
    assert short['update_scores'] == {'blocked': 1, 'would_fit': 0, 'quote_unknown': 0}


def test_other_blocks_earlier_signatures_and_paused_servers_are_not_counted(admin, clock):
    configure(0.10)
    # Blocked for a different reason: not a cap block.
    block_investigation('cap-other', 0.50, 0.10, reason='The provider rejected the API key.')
    assert preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked'] is None

    # Blocked by the cap on a paused server: not counted, like the blocked count.
    block_investigation('cap-paused', 0.50, 0.10)
    with Session() as session:
        session.merge(Setting(key=ai_policy.PREFIX + 'cap-paused', value={'paused': True}))
        session.commit()
    assert preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked'] is None

    # Blocked under an earlier model: already eligible again, so not counted.
    block_investigation('cap-old', 0.50, 0.10)
    with Session() as session:
        retry = session.get(ai_retry.TriageRetry, 'subject-cap-old0.5')
        retry.configuration = 'earlier-model-and-key-signature'
        session.commit()
    assert preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked'] is None


def test_unreadable_quote_is_reported_and_preview_stays_read_only(admin, clock):
    configure(0.10)
    block_investigation('cap-garbled', 0.50, 0.10, reason='The daily spend cap ($0.1000) is smaller, details lost')
    with Session() as session:
        before_retry = [(r.subject, r.state, r.reason, r.configuration)
                        for r in session.scalars(select(ai_retry.TriageRetry))]
        before_settings = session.get(Setting, 'config').value
        audits = session.scalar(select(func.count()).select_from(Audit).where(Audit.action != 'request'))
    result = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=5.0)
    assert result['cap_blocked']['investigations'] == {'blocked': 1, 'would_fit': 0, 'quote_unknown': 1}
    # The expansion confirmation is unchanged by the summary.
    plain = preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=5.0)
    assert result['expansion_confirmation'] == plain['expansion_confirmation'] and result['expands']
    with Session() as session:
        assert [(r.subject, r.state, r.reason, r.configuration)
                for r in session.scalars(select(ai_retry.TriageRetry))] == before_retry
        assert session.get(Setting, 'config').value == before_settings
        # Only the generic per-request access record is added; the preview writes no audit of its own.
        assert session.scalar(select(func.count()).select_from(Audit).where(Audit.action != 'request')) == audits


def test_no_blocks_or_ai_disabled_reports_null(admin, clock):
    configure(0.10)
    assert preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked'] is None
    block_investigation('cap-off', 0.50, 0.10)
    with Session() as session:
        row = session.get(Setting, 'config')
        session.merge(Setting(key='config', value={**row.value, 'ai_enabled': False}))
        session.commit()
    assert preview(admin, ai_control_mode='daily_cap', ai_daily_cap_usd=1.0)['cap_blocked'] is None


def test_preview_summary_is_administrator_only(client):
    assert client.post('/api/settings/ai/preview', json={'ai_control_mode': 'unthrottled'}).status_code in (401, 403)
