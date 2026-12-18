import os
import re

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app import route_roles
from app.main import ROLE_DEPENDENCIES, app, viewer_user

PASSWORD = os.environ['ADMIN_PASSWORD']

# Minimum role every route declares. Adding a route without an entry here fails
# test_every_route_has_an_expected_role, so each new route forces a role decision.
EXPECTED_ROLES = {
    ('GET','/api/hosts/{host_id}/posture'):'viewer',
    ('GET','/api/hosts/{host_id}/workloads'):'viewer',
    ('GET','/api/hosts/{host_id}/python-dependencies'):'viewer',
    ('GET','/api/python-packages'):'viewer',
    ('GET','/api/python-dependency-coverage'):'viewer',
    ('GET','/api/hosts/{host_id}/jar-dependencies'):'viewer',
    ('GET','/api/hosts/{host_id}/npm-dependencies'):'viewer',
    ('GET','/api/workload-images'):'viewer',
    ('GET','/api/posture/ssh'):'viewer',
    ('GET','/api/posture/coverage'):'viewer',
    ('GET','/api/hosts/{host_id}/posture/reviews'):'admin',
    ('POST','/api/hosts/{host_id}/posture/reviews'):'admin',
    ('GET','/api/hosts/{host_id}/posture/checks'):'viewer',
    ('GET','/api/hosts/{host_id}/posture/mac'):'viewer',
    ('PUT','/api/hosts/{host_id}/asset'):'admin',
    ('GET','/api/asset-groups'):'admin',
    ('PUT','/api/asset-groups'):'admin',
    ('POST','/api/asset-groups/review'):'admin',
    ('POST','/api/asset-groups/preview'):'admin',
    ('GET','/'):'public',
    ('GET','/api/ai/known-good/summary'):'admin',
    ('GET','/api/ai/known-good/lookups'):'admin',
    ('GET','/api/ai/known-good/candidates'):'admin',
    ('POST','/api/ai/known-good/{fingerprint}/revoke'):'admin',
    ('POST','/api/ai/known-good/{fingerprint}/review'):'admin',
    ('POST','/api/ai/provider-backoff/clear'):'admin',
    ('GET','/api/hosts/{host_id}/security/auto-plan-status'):'admin',
    ('GET','/api/security/auto-plan-status'):'admin',
    ('GET','/api/hosts/{host_id}/security/auto-plan-failed'):'admin',
    ('POST','/api/hosts/{host_id}/security/auto-plan-failed/retry'):'admin',
    ('GET','/api/security/auto-plan-failed'):'admin',
    ('POST','/api/security/auto-plan-failed/retry'):'admin',
    ('GET','/api/investigation-status/servers'):'admin',
    ('GET','/api/investigation-status/trusted-verification'):'admin',
    ('GET','/api/update-scores/blocked'):'admin',
    ('GET','/api/update-scores/status'):'admin',
    ('POST','/api/update-scores/blocked/retry'):'admin',
    ('GET','/api/ai/triage/timings'):'admin',
    ('GET','/api/ai/runs'):'admin',
    ('GET','/api/ai/runs/{run_id}'):'admin',
    ('GET','/api/ai/known-good/{fingerprint}/observations'):'admin',
    ('GET','/api/audit'):'admin',
    ('GET','/api/audit/entries/{entry_id}'):'admin',
    ('GET','/api/audit/export'):'admin',
    ('GET','/api/dashboard'):'viewer',
    ('GET','/api/fleet/updates'):'viewer',
    ('GET','/api/hosts'):'viewer',
    ('GET','/api/os-lifecycle/catalog'):'viewer',
    ('GET','/api/os-lifecycle/migration-queue'):'viewer',
    ('POST','/api/hosts'):'admin',
    ('DELETE','/api/hosts/{host_id}'):'admin',
    ('POST','/api/hosts/{host_id}/actions/refresh'):'operator',
    ('POST','/api/hosts/{host_id}/actions/{action}'):'admin',
    ('GET','/api/hosts/{host_id}/backups'):'admin',
    ('GET','/api/firmware/inventory'):'admin',
    ('GET','/api/firmware/compliance'):'admin',
    ('GET','/api/firmware/compliance/fleet'):'admin',
    ('GET','/api/hosts/{host_id}/firmware/snapshot'):'admin',
    ('GET','/api/hosts/{host_id}/firmware/history'):'admin',
    ('PUT','/api/hosts/{host_id}/firmware/daily'):'admin',
    ('POST','/api/hosts/{host_id}/firmware/snapshot'):'admin',
    ('GET','/api/hosts/{host_id}/firmware/inventory'):'admin',
    ('GET','/api/hosts/{host_id}/firmware/security'):'admin',
    ('GET','/api/hosts/{host_id}/firmware/bios'):'admin',
    ('PUT','/api/hosts/{host_id}/firmware/security/baseline'):'admin',
    ('POST','/api/hosts/{host_id}/firmware/security/comparisons'):'admin',
    ('POST','/api/hosts/{host_id}/firmware/security/exceptions'):'admin',
    ('GET','/api/hosts/{host_id}/connection'):'admin',
    ('PUT','/api/hosts/{host_id}/connection'):'admin',
    ('POST','/api/hosts/{host_id}/connection/test'):'admin',
    ('GET','/api/hosts/{host_id}/enrollment-endpoints'):'admin',
    ('POST','/api/hosts/{host_id}/enrollment-link'):'admin',
    ('PUT','/api/hosts/{host_id}/fingerprint'):'admin',
    ('GET','/api/hosts/{host_id}/history'):'admin',
    ('GET','/api/hosts/{host_id}/history/{record_id}'):'admin',
    ('GET','/api/hosts/{host_id}/installer'):'admin',
    ('PUT','/api/hosts/{host_id}/keys'):'admin',
    ('PUT','/api/hosts/{host_id}/lifecycle'):'admin',
    ('GET','/api/fleet/queries'):'viewer',
    ('POST','/api/fleet/queries'):'admin',
    ('PUT','/api/fleet/queries/{query_id}'):'admin',
    ('DELETE','/api/fleet/queries/{query_id}'):'admin',
    ('GET','/api/fleet/queries/{query_id}/results'):'viewer',
    ('GET','/api/fleet/patch-compliance'):'viewer',
    ('GET','/api/fleet/patch-compliance/servers'):'viewer',
    ('GET','/api/fleet/patch-compliance/servers.csv'):'viewer',
    ('GET','/api/hosts/{host_id}/packages'):'viewer',
    ('POST','/api/hosts/{host_id}/patch'):'operator',
    ('GET','/api/hosts/{host_id}/patch-policy'):'viewer',
    ('GET','/api/hosts/{host_id}/patch-preflight'):'operator',
    ('PUT','/api/hosts/{host_id}/patch-preflight'):'admin',
    ('GET','/api/hosts/{host_id}/patching'):'viewer',
    ('POST','/api/hosts/{host_id}/preview'):'operator',
    ('PUT','/api/hosts/{host_id}/priority'):'admin',
    ('GET','/api/hosts/{host_id}/release-blockers'):'admin',
    ('POST','/api/hosts/{host_id}/release-blockers/{job_id}/run-next'):'admin',
    ('GET','/api/hosts/{host_id}/releases'):'admin',
    ('POST','/api/hosts/{host_id}/releases'):'admin',
    ('GET','/api/hosts/{host_id}/releases/{plan_id}'):'admin',
    ('POST','/api/hosts/{host_id}/releases/{plan_id}/decision'):'admin',
    ('GET','/api/hosts/{host_id}/repositories'):'admin',
    ('PUT','/api/hosts/{host_id}/repositories'):'admin',
    ('GET','/api/hosts/{host_id}/repository-access'):'admin',
    ('PUT','/api/hosts/{host_id}/repository-access'):'admin',
    ('GET','/api/hosts/{host_id}/sbom'):'viewer',
    ('GET','/api/hosts/{host_id}/firmware/rpi-eeprom'):'admin',
    ('GET','/api/hosts/{host_id}/security'):'admin',
    ('POST','/api/hosts/{host_id}/security'):'admin',
    ('GET','/api/hosts/{host_id}/security/agent'):'admin',
    ('PUT','/api/hosts/{host_id}/security/agent'):'admin',
    ('POST','/api/hosts/{host_id}/security/agent/{action}'):'admin',
    ('GET','/api/hosts/{host_id}/security/ai-policy'):'admin',
    ('PUT','/api/hosts/{host_id}/security/ai-policy'):'admin',
    ('GET','/api/hosts/{host_id}/security/baseline'):'admin',
    ('POST','/api/hosts/{host_id}/security/baseline'):'admin',
    ('GET','/api/hosts/{host_id}/security/baseline/history'):'admin',
    ('GET','/api/hosts/{host_id}/security/evidence-archives'):'admin',
    ('GET','/api/hosts/{host_id}/security/evidence-archives/{archive_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/evidence-archives/{archive_id}/quarantine'):'admin',
    ('POST','/api/hosts/{host_id}/security/evidence-archives/{archive_id}/status'):'admin',
    ('GET','/api/hosts/{host_id}/security/evidence-copies'):'admin',
    ('POST','/api/hosts/{host_id}/security/evidence-copies/{copy_id}/acquire'):'admin',
    ('POST','/api/hosts/{host_id}/security/evidence-copies/{copy_id}/execute'):'admin',
    ('POST','/api/hosts/{host_id}/security/evidence-copies/{copy_id}/status'):'admin',
    ('GET','/api/hosts/{host_id}/security/execution-scans'):'admin',
    ('PUT','/api/hosts/{host_id}/security/execution-scans'):'admin',
    ('POST','/api/hosts/{host_id}/security/export'):'admin',
    ('GET','/api/hosts/{host_id}/security/history'):'admin',
    ('GET','/api/hosts/{host_id}/security/incidents'):'admin',
    ('PUT','/api/hosts/{host_id}/security/incidents/{incident_id}'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/plan'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/preservation'):'admin',
    ('GET','/api/hosts/{host_id}/security/incidents/{incident_id}/related'):'admin',
    ('GET','/api/hosts/{host_id}/security/incidents/{incident_id}/timeline'):'admin',
    ('GET','/api/hosts/{host_id}/security/incidents/{incident_id}/case'):'admin',
    ('PUT','/api/hosts/{host_id}/security/incidents/{incident_id}/case'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/case/detections'):'admin',
    ('PUT','/api/hosts/{host_id}/security/incidents/{incident_id}/case/progress'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/case/links'):'admin',
    ('DELETE','/api/hosts/{host_id}/security/incidents/{incident_id}/case/links/{link_id}'):'admin',
    ('PUT','/api/hosts/{host_id}/security/incidents/{incident_id}/owner'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/notes'):'admin',
    ('GET','/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions'):'admin',
    ('POST','/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions/{suppression_id}/revoke'):'admin',
    ('GET','/api/hosts/{host_id}/security/inspections'):'admin',
    ('POST','/api/hosts/{host_id}/security/inspections'):'admin',
    ('GET','/api/hosts/{host_id}/security/inspections/{inspection_id}/comparison'):'admin',
    ('GET','/api/hosts/{host_id}/security/persistence-incidents'):'admin',
    ('PUT','/api/hosts/{host_id}/security/persistence-incidents/{incident_id}'):'admin',
    ('GET','/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/plan'):'admin',
    ('POST','/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/plans/{plan_id}/approve'):'admin',
    ('GET','/api/hosts/{host_id}/security/persistence-monitor'):'admin',
    ('PUT','/api/hosts/{host_id}/security/persistence-monitor'):'admin',
    ('POST','/api/hosts/{host_id}/security/plans/{plan_id}/approve'):'admin',
    ('GET','/api/hosts/{host_id}/security/policy'):'admin',
    ('PUT','/api/hosts/{host_id}/security/policy'):'admin',
    ('GET','/api/hosts/{host_id}/malware-response'):'admin',
    ('PUT','/api/hosts/{host_id}/malware-response'):'admin',
    ('GET','/api/hosts/{host_id}/security/process-responses'):'admin',
    ('POST','/api/hosts/{host_id}/security/process-responses/{process_id}/actions/{action}'):'admin',
    ('GET','/api/hosts/{host_id}/security/process-responses/{process_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/process-responses/{process_id}/verify'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/checks'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/execute'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/export'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/process-preparations'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/processes'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/processes'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/release'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/repair-preparations'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/restore'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-health'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-health'):'admin',
    ('GET','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch'):'admin',
    ('PUT','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch/release'):'admin',
    ('POST','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/status'):'admin',
    ('PUT','/api/hosts/{host_id}/security/quarantines/{quarantine_id}/watch'):'admin',
    ('GET','/api/hosts/{host_id}/security/repair-preparations'):'admin',
    ('POST','/api/hosts/{host_id}/security/repair-preparations/{preparation_id}/stage'):'admin',
    ('GET','/api/hosts/{host_id}/security/repair-publications'):'admin',
    ('GET','/api/hosts/{host_id}/security/repair-publications/{publication_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/repair-publications/{publication_id}/release'):'admin',
    ('POST','/api/hosts/{host_id}/security/repair-publications/{publication_id}/status'):'admin',
    ('GET','/api/hosts/{host_id}/security/repair-stages'):'admin',
    ('GET','/api/hosts/{host_id}/security/repair-stages/{stage_id}/history'):'admin',
    ('POST','/api/hosts/{host_id}/security/repair-stages/{stage_id}/publish'):'admin',
    ('POST','/api/hosts/{host_id}/security/repair-stages/{stage_id}/status'):'admin',
    ('GET','/api/hosts/{host_id}/security/response-monitor'):'admin',
    ('PUT','/api/hosts/{host_id}/security/response-monitor'):'admin',
    ('GET','/api/hosts/{host_id}/security/service-monitor'):'admin',
    ('GET','/api/hosts/{host_id}/security/startup-inventory'):'admin',
    ('GET','/api/hosts/{host_id}/security/automation-conflicts'):'admin',
    ('POST','/api/hosts/{host_id}/security/vendor-inspections'):'admin',
    ('POST','/api/hosts/{host_id}/security/yara'):'admin',
    ('GET','/api/hosts/{host_id}/snapshot'):'admin',
    ('GET','/api/hosts/{host_id}/file-status'):'admin',
    ('GET','/api/spool-health'):'viewer',
    ('GET','/api/patch-attention'):'viewer',
    ('GET','/api/workload-coverage'):'viewer',
    ('GET','/api/hosts/{host_id}/spool-health'):'viewer',
    ('GET','/api/hosts/{host_id}/summary'):'viewer',
    ('GET','/api/hosts/{host_id}/integrity-findings'):'viewer',
    ('GET','/api/identity'):'self-service',
    ('POST','/api/identity/mfa'):'self-service',
    ('POST','/api/identity/mfa/confirm'):'self-service',
    ('PUT','/api/identity/password'):'self-service',
    ('DELETE','/api/identity/sessions'):'self-service',
    ('GET','/api/investigation-status'):'viewer',
    ('GET','/api/investigations'):'viewer',
    ('PUT','/api/investigations/{behavior_id}'):'admin',
    ('GET','/api/investigations/{behavior_id}/history'):'admin',
    ('GET','/api/investigations/{behavior_id}/history/{assessment_id}'):'admin',
    ('GET','/api/investigations/retriage-candidates'):'admin',
    ('POST','/api/investigations/retriage'):'admin',
    ('POST','/api/investigations/{behavior_id}/retriage'):'admin',
    ('POST','/api/investigations/blocked/retry'):'admin',
    ('GET','/api/hosts/{host_id}/investigations/blocked'):'admin',
    ('POST','/api/hosts/{host_id}/investigations/blocked/retry'):'admin',
    ('POST','/api/investigations/{behavior_id}/retry'):'admin',
    ('GET','/api/jobs'):'viewer',
    ('GET','/api/jobs/{job_id}'):'viewer',
    ('POST','/api/login'):'public',
    ('POST','/api/logout'):'self-service',
    ('GET','/api/metrics'):'viewer',
    ('GET','/api/notifications'):'self-service',
    ('GET','/api/notifications/arrivals'):'self-service',
    ('GET','/api/notifications/stream'):'self-service',
    ('GET','/api/notifications/unread-count'):'self-service',
    ('POST','/api/notifications/{event_id}/dismiss'):'self-service',
    ('POST','/api/notifications/{event_id}/read'):'self-service',
    ('POST','/api/notifications/{event_id}/restore'):'self-service',
    ('POST','/api/notifications/read-batch'):'self-service',
    ('POST','/api/notifications/dismiss-all'):'self-service',
    ('GET','/api/operations/alerts'):'admin',
    ('GET','/api/operations/alert-delivery/pending'):'admin',
    ('POST','/api/operations/alerts/{alert_id}/ack'):'admin',
    ('POST','/api/operations/jobs/{job_id}/cancel'):'admin',
    ('POST','/api/operations/jobs/{job_id}/reconcile'):'admin',
    ('GET','/api/operations/notifications'):'admin',
    ('PUT','/api/operations/notifications'):'admin',
    ('GET','/api/operations/alert-delivery-threshold'):'admin',
    ('PUT','/api/operations/alert-delivery-threshold'):'admin',
    ('POST','/api/operations/rollouts'):'admin',
    ('GET','/api/operations/rollout-ring-definitions'):'viewer',
    ('GET','/api/operations/rollout-ring-definitions/{ring_id}'):'viewer',
    ('GET','/api/operations/rollout-ring-definitions/{ring_id}/preview'):'viewer',
    ('POST','/api/operations/rollout-ring-definitions'):'admin',
    ('PUT','/api/operations/rollout-ring-definitions/{ring_id}'):'admin',
    ('DELETE','/api/operations/rollout-ring-definitions/{ring_id}'):'admin',
    ('PUT','/api/operations/smtp'):'admin',
    ('PUT','/api/operations/sso-binding'):'admin',
    ('GET','/api/operations/sso-bindings'):'admin',
    ('DELETE','/api/operations/sso-bindings/{digest}'):'admin',
    ('GET','/api/operations/workers'):'admin',
    ('GET','/api/operations/controllers'):'admin',
    ('GET','/api/operations/agents'):'admin',
    ('GET','/api/operations/deployment-health'):'admin',
    ('POST','/api/operations/workers/control'):'admin',
    ('POST','/api/operations/workers/remove'):'admin',
    ('GET','/api/operations/{host_id}/advisories'):'admin',
    ('GET','/api/cve-exposure/timing'):'admin',
    ('GET','/api/cve-exposure/fleet'):'admin',
    ('POST','/api/operations/{host_id}/advisories'):'admin',
    ('GET','/api/operations/{host_id}/python-advisories'):'admin',
    ('POST','/api/operations/{host_id}/python-advisories'):'admin',
    ('GET','/api/python-advisories/fleet'):'admin',
    ('PUT','/api/operations/{host_id}/observability'):'admin',
    ('PUT','/api/operations/{host_id}/recovery'):'admin',
    ('GET','/api/operations/freezes/reviews'):'admin',
    ('POST','/api/operations/freezes/reviews'):'admin',
    ('GET','/api/operations/freezes'):'admin',
    ('PUT','/api/operations/freezes'):'admin',
    ('PUT','/api/operations/deferrals/enforcement'):'admin',
    ('GET','/api/operations/deferrals'):'admin',
    ('POST','/api/operations/deferrals'):'admin',
    ('POST','/api/operations/deferrals/{deferral_id}/revise'):'admin',
    ('DELETE','/api/operations/deferrals/{deferral_id}'):'admin',
    ('GET','/api/firmware/policies'):'admin',
    ('PUT','/api/firmware/policies'):'admin',
    ('PUT','/api/hosts/{host_id}/firmware/device-class'):'admin',
    ('GET','/api/firmware/policies/preview'):'admin',
    ('GET','/api/operations/freezes/holidays'):'admin',
    ('PUT','/api/operations/freezes/holidays'):'admin',
    ('GET','/api/operations/{host_id}/probes'):'viewer',
    ('PUT','/api/operations/{host_id}/probes'):'admin',
    ('PUT','/api/operations/{host_id}/spool'):'admin',
    ('GET','/api/operations/{host_id}/window'):'admin',
    ('PUT','/api/operations/{host_id}/window'):'admin',
    ('GET','/api/operations/{host_id}/freeze'):'admin',
    ('GET','/api/package-history'):'viewer',
    ('POST','/api/recovery/receipts'):'admin',
    ('GET','/api/recovery/readiness'):'admin',
    ('GET','/api/schedules'):'admin',
    ('POST','/api/schedules'):'admin',
    ('GET','/api/schedules/{schedule_id}/eligibility'):'admin',
    ('GET','/api/schedules/calendar'):'admin',
    ('GET','/api/schedules/insights'):'admin',
    ('POST','/api/schedules/preview'):'admin',
    ('GET','/api/schedules/results'):'viewer',
    ('DELETE','/api/schedules/{schedule_id}'):'admin',
    ('PUT','/api/schedules/{schedule_id}'):'admin',
    ('GET','/api/security/coverage'):'admin',
    ('GET','/api/security/indicators/{sha256}'):'admin',
    ('GET','/api/session'):'viewer',
    ('GET','/api/settings'):'admin',
    ('PUT','/api/settings'):'admin',
    ('PUT','/api/settings/ai'):'admin',
    ('POST','/api/settings/ai/preview'):'admin',
    ('PUT','/api/settings/ai-pause'):'admin',
    ('PUT','/api/settings/ai-key'):'admin',
    ('GET','/api/settings/ai-control-status'):'admin',
    ('GET','/api/settings/ai-price-refresh'):'admin',
    ('PUT','/api/settings/ai-price-refresh'):'admin',
    ('POST','/api/settings/ai-price-refresh'):'admin',
    ('GET','/api/settings/ai-price-catalog'):'admin',
    ('POST','/api/settings/ai-price-catalog'):'admin',
    ('GET','/api/settings/ai-spend-by-purpose'):'admin',
    ('GET','/api/settings/ai-spend-by-purpose.csv'):'admin',
    ('GET','/api/settings/ai-spend-history'):'admin',
    ('GET','/api/settings/ai-spend-history.csv'):'admin',
    ('GET','/api/settings/ai-models'):'admin',
    ('GET','/api/settings/ai-connections'):'admin',
    ('PUT','/api/settings/ai-connections'):'admin',
    ('PUT','/api/settings/ai-connections/feature'):'admin',
    ('PUT','/api/settings/ai-connections/active'):'admin',
    ('GET','/api/settings/agent-maintenance'):'admin',
    ('PUT','/api/settings/agent-maintenance'):'admin',
    ('GET','/api/settings/malware-response'):'admin',
    ('PUT','/api/settings/malware-response'):'admin',
    ('GET','/api/settings/malware-response/overrides'):'admin',
    ('POST','/api/settings/ai-test'):'admin',
    ('GET','/api/settings/database'):'admin',
    ('PUT','/api/settings/database'):'admin',
    ('POST','/api/settings/database/test'):'admin',
    ('GET','/api/hosts/{host_id}/resource-history'):'admin',
    ('GET','/api/hosts/{host_id}/certificate-watch'):'admin',
    ('POST','/api/hosts/{host_id}/certificate-watch/check'):'admin',
    ('GET','/api/settings/certificate-watch'):'admin',
    ('PUT','/api/settings/certificate-watch'):'admin',
    ('PUT','/api/settings/history'):'admin',
    ('PUT','/api/settings/patching'):'admin',
    ('POST','/api/settings/service-tokens'):'admin',
    ('GET','/api/settings/service-tokens'):'admin',
    ('DELETE','/api/settings/service-tokens/{token_id}'):'admin',
    ('GET','/api/settings/service-tokens/scope'):'admin',
    ('POST','/api/settings/service-tokens/{token_id}/rotate'):'admin',
    ('GET','/api/sso'):'public',
    ('GET','/api/tls'):'admin',
    ('PUT','/api/tls'):'admin',
    ('PUT','/api/tls/{profile}'):'admin',
    ('GET','/api/users'):'admin',
    ('POST','/api/users/{username}/mfa/reset'):'admin',
    ('PUT','/api/users'):'admin',
    ('GET','/auth/sso'):'public',
    ('GET','/auth/sso/callback'):'public',
    ('GET','/enroll/{token}'):'public',
    ('GET','/healthz'):'public',
    ('GET','/readyz'):'public',
}


def test_every_route_has_an_expected_role():
    declared = route_roles.inventory(app, ROLE_DEPENDENCIES)
    assert sorted(set(declared) - set(EXPECTED_ROLES)) == [], 'route has no entry in EXPECTED_ROLES'
    assert sorted(set(EXPECTED_ROLES) - set(declared)) == [], 'EXPECTED_ROLES lists a route that no longer exists'
    assert {k: v for k, v in declared.items() if v != EXPECTED_ROLES[k]} == {}


def test_route_without_a_role_fails_closed():
    undeclared = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @undeclared.get('/api/new-report')
    def new_report():
        return {}

    with pytest.raises(RuntimeError, match='declares no role'):
        route_roles.inventory(undeclared, ROLE_DEPENDENCIES)


def test_declared_role_route_and_public_allow_list_are_checked():
    ok = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @ok.get('/api/new-report')
    def new_report(user=Depends(viewer_user)):
        return {}

    assert route_roles.inventory(ok, ROLE_DEPENDENCIES) == {('GET', '/api/new-report'): 'viewer'}
    public_with_role = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @public_with_role.get('/healthz')
    def health(user=Depends(viewer_user)):
        return {}

    with pytest.raises(RuntimeError, match='public but also declares'):
        route_roles.inventory(public_with_role, ROLE_DEPENDENCIES)


def test_application_refuses_to_start_when_a_route_has_no_role():
    app.add_api_route('/api/unprotected-probe', lambda: {}, methods=['GET'])
    try:
        with pytest.raises(RuntimeError, match='declares no role'):
            with TestClient(app):
                pass
    finally:
        app.router.routes.pop()


def concrete(path):
    return re.sub(r'\{[^}]+\}', 'missing-id', path)


def session_for(admin, role):
    name = 'test-' + role
    assert admin.put('/api/users', json={'username': name, 'password': 'role-password-long-enough', 'role': role, 'enabled': True}).status_code == 200
    client = TestClient(app)
    result = client.post('/api/login', json={'username': name, 'password': 'role-password-long-enough'})
    assert result.status_code == 200
    client.headers['X-CSRF-Token'] = result.json()['csrf']
    return client


def authenticated(declared_role):
    return sorted(key for key, role in EXPECTED_ROLES.items() if role == declared_role)


def call(client, method, path):
    return client.request(method, concrete(path), json={} if method not in ('GET', 'DELETE') else None)


def test_unauthenticated_requests_are_rejected_on_every_declared_route(client):
    anonymous = TestClient(app)
    for role in ('viewer', 'operator', 'admin', 'self-service'):
        for method, path in authenticated(role):
            assert call(anonymous, method, path).status_code == 401, (method, path)


def test_viewer_is_refused_every_admin_and_operator_route(admin):
    viewer = session_for(admin, 'viewer')
    for role in ('admin', 'operator'):
        for method, path in authenticated(role):
            assert call(viewer, method, path).status_code == 403, (method, path)


def test_operator_is_refused_every_admin_route_but_may_reach_operator_routes(admin):
    operator = session_for(admin, 'operator')
    for method, path in authenticated('admin'):
        assert call(operator, method, path).status_code == 403, (method, path)
    for method, path in authenticated('operator'):
        assert call(operator, method, path).status_code not in (401, 403), (method, path)


def test_each_role_reaches_the_routes_it_may_use(admin):
    viewer = session_for(admin, 'viewer')
    for method, path in authenticated('viewer'):
        assert call(viewer, method, path).status_code not in (401, 403), (method, path)
    for method, path in authenticated('self-service'):
        if path in (
            '/api/logout',
            '/api/identity/password',
            '/api/identity/mfa',
            '/api/identity/mfa/confirm',
            '/api/identity/sessions',
            '/api/notifications/stream',
        ):
            continue  # mutating or long-lived calls have dedicated authorization coverage
        assert call(viewer, method, path).status_code not in (401, 403), (method, path)
    for method, path in authenticated('admin'):
        if method == 'GET' or '{' in path:
            assert call(admin, method, path).status_code != 403, (method, path)
