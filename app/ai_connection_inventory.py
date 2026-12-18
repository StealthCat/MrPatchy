"""Legacy OpenAI inventory, staged feature model overrides and runtime routes.

Staged overrides never change live requests. An administrator explicitly
activates the staged model for a runtime-routed feature, which copies it into a
separate active setting; runtime call sites then resolve and freeze their route
through ``app.ai_routing``.
"""

import re

from . import ai_pricing, ai_routing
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
ACTIVE_ROUTES_KEY = 'ai_active_feature_models'
# Features whose call site resolves its model through app.ai_routing (#1939).
RUNTIME_ROUTED_FEATURES = ('startup_plan', 'incident_plan', 'release_configuration', 'update_scoring',
                           'triage_first', 'triage_followup')
CONNECTION_ID = 'legacy-openai'
MODEL_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}')


def staged_routes(session):
    row = session.get(Setting, STAGED_ROUTES_KEY)
    return row.value if row else {'revision': 0, 'overrides': {}}


def active_routes(session):
    row = session.get(Setting, ACTIVE_ROUTES_KEY)
    return row.value if row else {'revision': 0, 'overrides': {}}


def activated_overrides(staged, features):
    """The active replacement copying the staged model for each selected feature.

    Unselected features inherit the default model. Prices are rechecked now."""
    if len(set(features)) != len(features):
        raise ValueError('Select each feature at most once.')
    for feature in features:
        if feature not in RUNTIME_ROUTED_FEATURES:
            raise ValueError(f'{feature} does not support live model routing yet.')
        if not staged['overrides'].get(feature):
            raise ValueError(f'{feature} has no staged model override to activate.')
    return validated_overrides({feature: staged['overrides'][feature] for feature in features})


def routing_config(config, active):
    """Build the app.ai_routing configuration for the single legacy connection."""
    default = config.get('ai_model')
    default = default if isinstance(default, str) and MODEL_ID.fullmatch(default) else None
    models = {default: {'structured': True}} if default else {}
    features = {}
    for feature, model in (active.get('overrides') or {}).items():
        if feature in RUNTIME_ROUTED_FEATURES and isinstance(model, str) and MODEL_ID.fullmatch(model):
            features[feature] = {'connection': CONNECTION_ID, 'model': model}
            models[model] = {'structured': True}
    revision = active.get('revision')
    return {'revision': revision if isinstance(revision, int) else 0,
            'default': {'connection': CONNECTION_ID, 'model': default} if default else {},
            'features': features,
            'connections': {CONNECTION_ID: {'provider': 'openai', 'enabled': True, 'models': models}}}


def resolve(config, active, feature):
    return ai_routing.resolve_route(feature, routing_config(config, active))


def check_transmission(config, active, feature, frozen=None):
    """Return the route for an outbound call, or raise ValueError without sending.

    A frozen route must still resolve to exactly the same route; any change
    fails safe instead of sending to another model. An absent model price is advisory. Catalog errors still block overrides."""
    if feature in (active or {}).get('disabled', ()):
        raise ValueError(f'AI is disabled for {feature}. No AI call sent.')
    current = resolve(config, active, feature)
    if frozen is not None:
        checked = ai_routing.revalidate(frozen, routing_config(config, active))
        # A failed revalidation (including a non-object persisted route) is
        # rejected before the frozen route is read field by field.
        # Features share one activation revision, so activating another
        # feature changes only the revision; that alone is not a route change.
        unchanged = checked['ok'] and current['ok'] and all(
            current['route'].get(key) == frozen.get(key)
            for key in ('feature', 'provider', 'connection', 'model', 'source'))
        if not checked['ok'] or (checked['drift'] and not unchanged) or frozen.get('feature') != feature:
            raise ValueError('The AI model route changed after this work was queued; no AI call sent. '
                             'Request it again to use the current route.')
    if not current['ok']:
        raise ValueError(f'AI model route unavailable: {current["reason"]} No AI call sent.')
    route = current['route']
    if route['source'] == 'feature':
        pricing = ai_pricing.model_status(route['model'])
        if not pricing['ok'] and pricing.get('code') != 'model':
            raise ValueError(f'The {feature} model {route["model"]} cannot be priced: {pricing["reason"]} No AI call sent.')
    return route


def triage_models(config, active):
    """Freeze both possible calls before admission, including override price checks."""
    active = active or {}
    overrides = active.get('overrides') or {}

    def selected(feature):
        # Keep the previous retry identity even before a default has been set.
        if feature not in overrides and not config.get('ai_model'):
            return config.get('ai_model')
        route = check_transmission(config, active, feature)
        if feature in overrides and route['source'] != 'feature':
            raise ValueError('Invalid active triage model override')
        return route['model']

    disabled = active.get('disabled', ())
    if 'triage_first' in disabled:
        return None, None
    first = selected('triage_first')
    return first, first if 'triage_followup' in disabled else selected('triage_followup')


def validated_overrides(overrides):
    """Normalize a complete staged replacement while checking catalog health."""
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
        if not pricing['ok'] and pricing.get('code') != 'model':
            raise ValueError(f'{feature}: {pricing["reason"]}')
        result[feature] = model
    return result


def inventory(config, credential_saved, active=None):
    connection_id = CONNECTION_ID
    active_overrides = (active or {}).get('overrides') or {}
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
        disabled = (active or {}).get('disabled', ())
        enabled = enabled and feature not in disabled and not (
            feature == 'triage_followup' and 'triage_first' in disabled)
        override = active_overrides.get(feature) if feature in RUNTIME_ROUTED_FEATURES else None
        effective = (override or model) if requires_model else None
        features.append({
            'id': feature,
            'connection': connection_id,
            'scope': 'host' if host_feature else 'connection',
            'model': effective,
            'model_source': None if not requires_model else ('feature' if override else 'default'),
            'live_routing': feature in RUNTIME_ROUTED_FEATURES,
            'billable': requires_model,
            'enabled_by_settings': enabled,
            'configuration_complete': credential_saved and (not requires_model or effective is not None),
        })
    return {
        'connections': [{'id': connection_id, 'provider': 'openai',
                         'credential_saved': credential_saved, 'default_model': model}],
        'features': features,
    }
