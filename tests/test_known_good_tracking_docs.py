"""Roadmap B tracking must not list delivered known-good cache work as open (#2757)."""
import pathlib

from app import known_good, known_good_lookups, known_good_notifications, main

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs' / 'SECURITY_IMPLEMENTATION.md'

STALE = (
    'Dashboard presentation and matched production acceptance remain open',
    'Hit/miss reasons, saved-call or cost estimates and matched production acceptance remain open',
    'Recording review completion, notifying administrator-initiated revocations, hit/miss reasons '
    'and saved-call estimates remain open',
    'Durable miss counters, saved-call estimates and matched production acceptance remain open',
    'Hit/miss reasons and matched production acceptance remain open',
    'Recording review completion, hit/miss reasons and matched production acceptance remain open',
)


def _text():
    # Collapse wrapping so a reflowed stale sentence is still caught.
    return ' '.join(DOC.read_text(encoding='utf-8').split())


def _routes():
    return {(method, route.path) for route in main.app.routes for method in getattr(route, 'methods', ())}


def test_delivered_known_good_work_exists():
    assert callable(known_good.explain_miss)  # hit/miss reasons (#763)
    assert callable(known_good_lookups.summary)  # durable counters (#802)
    assert callable(known_good.avoided_estimate)  # saved-call estimates (#749)
    assert known_good_notifications.REVOKED_KIND == 'candidate-revoked'  # admin revocation notice (#779)
    routes = _routes()
    assert ('GET', '/api/ai/known-good/lookups') in routes
    assert ('POST', '/api/ai/known-good/{fingerprint}/review') in routes  # review completion (#781)
    fleet = (ROOT / 'app' / 'static' / 'fleet.js').read_text(encoding='utf-8')
    assert 'Fleet known-good cache' in fleet and 'Cache lookup outcomes' in fleet  # dashboard (#713, #802)


def test_known_good_tracking_does_not_list_delivered_work_as_open():
    text = _text()
    # Compare booleans so a failure never diffs the whole document.
    stale = [sentence for sentence in STALE if sentence in text]
    assert stale == []


def test_known_good_tracking_names_delivering_checkpoints_and_keeps_production_gap():
    text = _text()
    expected = (
        'Dashboard presentation is delivered by worker checkpoint #713 (see #2757).',
        'Later worker checkpoints deliver review completion (#781), notices for '
        'administrator-initiated revocations (#779), hit/miss reasons (#763, #802) and '
        'saved-call estimates (#749); see #2757.',
        'Durable miss counters are delivered by worker checkpoint #802 and saved-call '
        'estimates by #749 (see #2757).',
    )
    missing = [sentence for sentence in expected if sentence not in text]
    assert missing == []
    assert text.count('(see #2757). Matched production acceptance remains open.') == 5

