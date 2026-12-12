"""Roadmap A tracking must not list delivered AI blocker producers as open (#2717)."""
import pathlib

from app import ai_budget, ai_credential_notifications, ai_provider_backoff

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs' / 'SECURITY_IMPLEMENTATION.md'

STALE = (
    'Missing-key and unknown-pricing blocker producers remain open',
    'blocker producers (missing key, unknown pricing, provider backoff) remain open',
)


def _text():
    # Collapse wrapping so a reflowed stale sentence is still caught.
    return ' '.join(DOC.read_text(encoding='utf-8').split())


def test_delivered_blocker_producers_exist():
    assert callable(ai_credential_notifications.publish)
    assert callable(ai_budget.publish_unpriced_model_notification)
    assert callable(ai_provider_backoff.publish_notification)


def test_security_implementation_does_not_list_delivered_producers_as_open():
    text = _text()
    for sentence in STALE:
        assert sentence not in text, sentence


def test_tracking_names_the_delivering_checkpoints():
    text = _text()
    assert ('missing or unreadable saved key (worker checkpoint #769), unpriced saved '
            'model (#735) and shared provider backoff (#696); see #2717.') in text
    assert ('The missing-key (worker checkpoint #769) and unknown-pricing (#735) blocker '
            'producers are now delivered; see #2717.') in text
    # The real remaining limitation stays documented.
    assert 'near-exhaustion is not detected' in text
