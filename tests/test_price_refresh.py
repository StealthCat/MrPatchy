"""Public rate checks use only recorded numeric rows. Never contact a vendor in CI."""
from decimal import Decimal
import html
import json
from pathlib import Path
import time

import pytest
from sqlalchemy import select

from app import ai_pricing as prices, notifications, price_refresh as refresh, price_source as source
from app.db import Audit, Session

URL = '/api/settings/ai-price-refresh'
MINI = '''<code>gpt-5-mini-2025-08-07</code><button aria-label="Batch API price" aria-checked="false"></button>
Text tokens Per 1M tokens ∙ Batch API price Input $0.25 Cached input $0.025 Output $2.00'''


@pytest.fixture
def pages(monkeypatch):
    # Narrow extract of TextTokenPricingTables, 2026-12-16, without surrounding markup.
    tables = json.loads(Path(__file__).with_name('price_rows.json').read_text())

    def fetch(path):
        if path == source.MINI:
            return MINI
        assert path == source.MAIN
        return ''.join('<astro-island component-export="TextTokenPricingTables" props="' +
                       html.escape(json.dumps(t)) + '"></astro-island>' for t in tables)

    monkeypatch.setattr(source, 'fetch', fetch)
    return tables


def test_extract_all_models_and_rates(pages):
    assert source.download() == prices.RATES


@pytest.mark.parametrize('change', ['missing', 'duplicate', 'missing_field', 'bad_rate', 'tier', 'ambiguous'])
def test_malformed_prices_leave_deadline_and_revision_unchanged(admin, pages, change):
    rows = pages[0]['rows'][1]
    if change == 'missing':
        rows.pop()
    elif change == 'duplicate':
        rows.append(rows[0])
    elif change == 'missing_field':
        rows[0][1].pop()
    elif change == 'bad_rate':
        rows[0][1][1][1] = 10001
    elif change == 'tier':
        pages[1]['rows'][1][0][1][1][1] = 999
    else:
        pages.append(pages[0])
    before = prices.active_catalog()
    assert admin.post(URL).json()['error']
    assert prices.active_catalog() == before


@pytest.mark.parametrize('text', ['', MINI.replace('0.025', '-'), MINI * 2, MINI.replace('false', 'true')])
def test_reject_ambiguous_or_missing_fallback(text):
    with pytest.raises(ValueError):
        source.mini_rates(text)


def test_schedule_and_disable(admin, monkeypatch, pages):
    calls = []
    original = source.fetch
    monkeypatch.setattr(source, 'fetch', lambda path: calls.append(path) or original(path))
    assert admin.get(URL).json()['enabled']
    assert not refresh.refresh(scheduled=True)
    assert admin.put(URL, json={'enabled': False}).json()['next_attempt'] is None
    monkeypatch.setattr(prices, 'EXPIRES_AT', int(time.time()) - 1)
    assert admin.post(URL).status_code == 409
    assert not refresh.refresh(scheduled=True)
    assert calls == []
    admin.put(URL, json={'enabled': True})
    assert refresh.refresh(scheduled=True)
    assert not refresh.refresh(scheduled=True)
    assert calls == [source.MAIN, source.MINI]
    assert prices.active_catalog()['origin'] == 'automatic'
    assert prices.catalog_status()['fresh']
    with Session() as session:
        assert session.scalar(select(Audit).where(Audit.action == 'refresh AI price catalog'))


def test_failure_retries_and_keeps_expiry(admin, monkeypatch):
    monkeypatch.setattr(prices, 'EXPIRES_AT', int(time.time()) + 1000)
    before = prices.active_catalog()
    def failed():
        raise TimeoutError('untrusted text')
    monkeypatch.setattr(source, 'download', failed)
    assert refresh.refresh(scheduled=True)
    assert not refresh.refresh(scheduled=True)
    status = admin.get(URL).json()
    assert 'HTTPS' in status['error'] and 'untrusted' not in status['error']
    assert status['next_attempt'] >= status['last_attempt'] + refresh.RETRY
    assert prices.active_catalog() == before


@pytest.mark.parametrize('factor', ['0.49', '0.5', '2', '2.01'])
def test_review_threshold_notifications_and_pinned_call(admin, monkeypatch, factor):
    before = prices.active_catalog()
    changed = dict(before['rates'])
    changed['gpt-4.1'] = (str(Decimal('2') * Decimal(factor)), *changed['gpt-4.1'][1:])
    monkeypatch.setattr(source, 'download', lambda: changed)
    with prices.call_snapshot():
        state = admin.post(URL).json()
        assert prices.call_catalog() == before
    if factor in ('0.49', '2.01'):
        assert prices.active_catalog() == before
        assert state['pending']['gpt-4.1'][0] == prices.normalized_rate(changed['gpt-4.1'][0])
        result = admin.post('/api/settings/ai-price-catalog', json={
            'expected_revision': state['review_for'], 'rates': state['pending'], 'days': 14,
            'checked_source': True, 'confirmation': 'CONFIRM PRICES'})
        assert result.json()['origin'] == 'administrator'
        assert 'pending' not in admin.get(URL).json()
    else:
        assert prices.active_catalog()['origin'] == 'automatic'
        with Session() as session:
            assert notifications.count_for_user(session, 'admin', source='ai') == 1
            assert 'gpt-4.1 input' in session.scalar(select(Audit).where(Audit.action == 'refresh AI price catalog')).detail


def test_admin_csrf_and_strict_boolean(admin):
    assert admin.put(URL, json={'enabled': 'true'}).status_code == 422
    del admin.headers['X-CSRF-Token']
    assert admin.post(URL).status_code == 403
    assert admin.put(URL, json={'enabled': False}).status_code == 403


@pytest.mark.parametrize('mode', ['redirect', 'too_big', 'timeout', 'truncated', 'ok'])
def test_fixed_https_source_and_response_limits(monkeypatch, mode):
    from email.message import Message
    from types import SimpleNamespace
    from unittest.mock import Mock

    connection = Mock()
    response = connection.getresponse.return_value
    response.status = 302 if mode == 'redirect' else 200
    response.headers = Message()
    response.headers['Content-Type'] = 'text/html'
    response.length = 1 if mode == 'truncated' else 0
    response.read1.side_effect = [b'x' * (source.LIMIT + 1) if mode == 'too_big' else b'body', b'']
    constructor = Mock(return_value=connection)
    monkeypatch.setattr(source, 'HTTPSConnection', constructor)
    monkeypatch.setattr(source, 'time', SimpleNamespace(monotonic=Mock(side_effect=[0, 16 if mode == 'timeout' else 1, 2])))
    with pytest.raises(ValueError):
        source.fetch('https://example.org')
    constructor.assert_not_called()
    if mode == 'ok':
        assert source.fetch(source.MAIN) == 'body'
    else:
        with pytest.raises(ValueError):
            source.fetch(source.MAIN)
    constructor.assert_called_once_with('developers.openai.com', timeout=5)
    connection.request.assert_called_once_with('GET', '/api/docs/pricing', headers={'Accept': 'text/html'})
    connection.close.assert_called_once()


def test_tick_only_starts_one_due_task(admin, monkeypatch):
    from unittest.mock import Mock
    thread = Mock()
    monkeypatch.setattr(refresh, '_task', None)
    monkeypatch.setattr(refresh, 'threading', Mock(Thread=thread))
    due = refresh.status()['next_attempt']
    refresh.tick(due - 1)
    thread.assert_not_called()
    refresh.tick(due)
    refresh.tick(due + 30)
    thread.return_value.start.assert_called_once()
