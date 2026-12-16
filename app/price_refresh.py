"""Controller-only price checks. Serialize changes with manual price confirmation."""
from decimal import Decimal
from http.client import HTTPException
import logging
import threading
import time

from . import ai_pricing as prices, notifications, price_source
from .coordination import Lock
from .db import Session, Setting, audit

KEY = 'ai_price_refresh'
DAY = 86400
RETRY = 6 * 3600
LEAD = 7 * DAY


def _state(session):
    row = session.get(Setting, KEY)
    return dict(row.value) if row else {'enabled': True}


def _due(state, catalog):
    if not state['enabled']:
        return None
    return max(state.get('retry_at', 0), catalog['expires_at'] - LEAD)


def status():
    with Session() as session:
        state = _state(session)
        catalog = prices.active_catalog(session=session)
        if 'pending' in state and state.get('review_for') != prices.revision(catalog):
            state.pop('pending', None)
        return dict(state, next_attempt=_due(state, catalog), catalog=prices.catalog_status(catalog=catalog))


def configure(enabled, actor):
    with Lock('ai-price-catalog'), Session() as session:
        state = _state(session)
        state['enabled'] = enabled
        session.merge(Setting(key=KEY, value=state))
        audit(session, 'configure AI price refresh', f'{actor} automatic checks enabled={enabled}')
        session.commit()


def needs_review(current, proposed):
    for model, values in proposed.items():
        if model not in current['rates']:
            return True
        for old, new in zip(current['rates'][model], values):
            if old is not None and not Decimal(old) / 2 <= Decimal(new) <= Decimal(old) * 2:
                return True
    return False


def _apply(session, state, catalog, rates, now, actor):
    value, changes = prices.confirmation(rates, 30, actor, now, catalog)
    if now <= catalog['verified_at']:
        raise ValueError('Clock has not advanced')
    state.update(last_fetch=now, error='', retry_at=0)
    if needs_review(catalog, rates):
        state.update(pending=value['rates'], review_for=prices.revision(catalog), retry_at=now + RETRY)
        audit(session, 'hold AI price refresh', actor + ' review required: ' + '; '.join(changes))
        return
    state.pop('pending', None)
    state.pop('review_for', None)
    value.update(version=value['version'].replace('admin-', 'auto-'), confirmed_by='')
    session.merge(Setting(key=prices.STORED_KEY, value=value))
    audit(session, 'refresh AI price catalog', actor + ' ' + value['version'] + ' replacing ' +
          catalog['version'] + ' USD per million: ' + ('; '.join(changes) or 'unchanged'))
    if changes:
        notifications.publish(session, source='ai', kind='price-change', subject_type='price-catalog',
                              subject_id='openai', subject_revision=value['version'], severity='medium',
                              reason='Public AI token prices changed. Review the new rates and audit history.',
                              deep_link='#settings/ai/limits', minimum_role='admin', now=now)


def refresh(actor='scheduler', *, scheduled=False):
    with Lock('ai-price-catalog') as lock:
        with Session() as session:
            state = _state(session)
            catalog = prices.active_catalog(session=session)
        due = _due(state, catalog)
        if due is None or (scheduled and time.time() < due):
            return False
        state['last_attempt'] = int(time.time())
        try:
            rates = price_source.download()
        except (OSError, HTTPException):
            error = 'Could not reach the pricing source. Check outbound HTTPS and try again.'
        except (ValueError, KeyError, TypeError, IndexError, ArithmeticError, RecursionError):
            error = 'Could not verify every published rate. The active catalog was left unchanged.'
        else:
            error = ''
        if not lock.owned():
            raise RuntimeError('Lost catalog lock')
        with Session() as session:
            now = int(time.time())
            if not error:
                try:
                    _apply(session, state, catalog, rates, now, actor)
                except ValueError:
                    session.rollback()
                    state = _state(session)
                    state.update(last_attempt=now)
                    error = 'Could not verify the catalog or controller clock. Check the time and rates.'
            if error:
                state.update(error=error, retry_at=now + RETRY)
                audit(session, 'AI price refresh failed', actor + ' ' + error)
            session.merge(Setting(key=KEY, value=state))
            session.commit()
        return True


def _run():
    try:
        refresh(scheduled=True)
    except Exception:
        logging.getLogger(__name__).exception('Could not complete scheduled price refresh')


_task = None


def tick(now):
    """Only the elected scheduler starts checks. Network I/O stays off its tick thread."""
    global _task
    if _task is not None and _task.is_alive():
        return
    due = status()['next_attempt']
    if due is not None and now >= due:
        _task = threading.Thread(target=_run, name='price-catalog', daemon=True)
        _task.start()
