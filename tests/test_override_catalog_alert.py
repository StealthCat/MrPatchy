"""The pricing-catalog alert also covers uncapped installations with a live model override (#3430)."""
from app import ai_connection_inventory, ai_pricing, notifications, operations
from app.db import Session, Setting
from app.security import seal


def configure(overrides):
    with Session() as session:
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model',
                                                   'ai_control_mode': 'rate', 'ai_rate_per_hour': 20}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture')}))
        session.merge(Setting(key=ai_connection_inventory.ACTIVE_ROUTES_KEY,
                              value={'revision': 1, 'overrides': overrides}))
        session.commit()


def state():
    with Session() as session:
        alert = session.query(operations.Alert).filter_by(kind='AI pricing catalog').one_or_none()
        event = session.query(notifications.NotificationEvent).filter_by(kind='pricing-catalog').one_or_none()
        revision = session.get(notifications.NotificationRevision, (event.id, event.revision)) if event else None
        return (alert.state, alert.message) if alert else None, (revision.severity, revision.lifecycle) if revision else None


def test_uncapped_override_reports_an_unusable_catalog_and_resolves(admin):
    configure({'triage_first': 'gpt-4.1-mini'})
    warning_at = ai_pricing.EXPIRES_AT - operations.AI_PRICING_CATALOG_WARNING_SECONDS
    operations.collect_alerts(warning_at - 1)
    assert state() == (None, None)

    operations.collect_alerts(warning_at)
    alert, revision = state()
    assert alert[0] == 'open' and 'before AI use cases with a live model override stop.' in alert[1]
    assert revision == ('medium', 'active')

    operations.collect_alerts(ai_pricing.EXPIRES_AT)
    alert, revision = state()
    assert alert[0] == 'open' and 'is expired. AI use cases with a live model override send nothing until' in alert[1]
    assert 'Capped' not in alert[1] and revision == ('high', 'active')

    configure({})
    operations.collect_alerts(ai_pricing.EXPIRES_AT + 60)
    alert, revision = state()
    assert alert[0] == 'resolved' and revision == ('info', 'resolved')


def test_uncapped_installation_without_an_override_stays_silent(admin, monkeypatch):
    configure({})
    monkeypatch.setattr(ai_pricing, 'catalog_status', lambda *args, **kwargs: (_ for _ in ()).throw(
        AssertionError('No catalog read without a cap or a live override')))
    operations.collect_alerts(ai_pricing.EXPIRES_AT)
    assert state() == (None, None)
