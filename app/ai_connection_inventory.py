"""Legacy OpenAI inventory and validation for staged feature model overrides."""

import re

from . import ai_pricing
from .db import Setting


HOST_FEATURES = (
    'triage_first',
    'triage_followup',
    'update_scoring',
    'incident_plan',
    'startup_plan',
    'release_configuration',
)
STAGED_ROUTES_KEY = 'ai_staged_feature_models'
MODEL_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}')


def staged_routes(session):
    row = session.get(Setting, STAGED_ROUTES_KEY)
    return row.value if row else {'revision': 0, 'overrides': {}}


def validated_overrides(overrides):
    """Normalize a complete staged replacement using currently verified prices."""
    result = {}
    for feature, selection in overrides.items():
        if feature not in HOST_FEATURES:
            raise ValueError('Only host AI features can have a staged model override.')
        model = selection.strip()
        if not model:
            continue
        if not MODEL_ID.fullmatch(model):
            raise ValueError(f'Enter a valid API model ID for {feature}.')
        pricing = ai_pricing.model_status(model)
        if not pricing['ok']:
            raise ValueError(f'{feature}: {pricing["reason"]}')
        result[feature] = model
    return result


def inventory(config, credential_saved):
    connection_id = 'legacy-openai'
    model = config.get('ai_model')
    if not isinstance(model, str) or not MODEL_ID.fullmatch(model):
        model = None

    features = []
    for feature in (*HOST_FEATURES, 'connection_test', 'model_discovery'):
        host_feature = feature in HOST_FEATURES
        requires_model = feature != 'model_discovery'
        enabled = not config.get('ai_integration_paused') and (not host_feature or bool(config['ai_enabled']))
        if feature == 'update_scoring':
            enabled = enabled and bool(config['ai_updates_enabled'])
        features.append({
            'id': feature,
            'connection': connection_id,
            'scope': 'host' if host_feature else 'connection',
            'model': model if requires_model else None,
            'billable': requires_model,
            'enabled_by_settings': enabled,
            'configuration_complete': credential_saved and (not requires_model or model is not None),
        })
    return {
        'connections': [{'id': connection_id, 'provider': 'openai',
                         'credential_saved': credential_saved, 'default_model': model}],
        'features': features,
    }
