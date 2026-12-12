"""Saved fleet queries filtered by server asset metadata (#2434, part of #344)."""
import time
from app.db import Session, Host
from app.fleet_queries import FleetFilter, definition
from test_fleet_queries import add_host, add_package, save
from test_operations import login_as


def set_asset(host_id, **asset):
    base = {'tags': [], 'site': '', 'owner': '', 'environment': '', 'criticality': ''}
    with Session() as s:
        s.get(Host, host_id).asset = base | asset
        s.commit()


def names(admin, query):
    r = admin.get('/api/fleet/queries/' + query['id'] + '/results')
    assert r.status_code == 200, r.text
    return r.json()


def fleet(admin):
    a = add_host('alpha'); b = add_host('bravo'); c = add_host('charlie'); d = add_host('delta')
    gone = add_host('gone', deleted=5); bare = add_host('bare')
    set_asset(a, owner='payments', site='lon1', environment='production', criticality='critical')
    set_asset(b, owner='payments', site='nyc2', environment='staging', criticality='high')
    set_asset(c, owner='Payments', site='lon1', environment='production', criticality='low')
    set_asset(d, owner='search', site='lon1', environment='production', criticality='critical')
    set_asset(gone, owner='payments', site='lon1', environment='production', criticality='critical')
    with Session() as s:
        s.get(Host, bare).asset = None
        s.commit()
    return a, b, c, d


def test_each_asset_field_narrows_exactly_and_case_sensitively(admin):
    fleet(admin)
    assert [h['name'] for h in names(admin, save(admin, 'owner', owner='payments'))['hosts']] == ['alpha', 'bravo']
    assert [h['name'] for h in names(admin, save(admin, 'site', site='lon1'))['hosts']] == ['alpha', 'charlie', 'delta']
    assert [h['name'] for h in names(admin, save(admin, 'env', environment='staging'))['hosts']] == ['bravo']
    assert [h['name'] for h in names(admin, save(admin, 'crit', criticality='critical'))['hosts']] == ['alpha', 'delta']
    # Substrings and other letter case do not match.
    assert names(admin, save(admin, 'partial', owner='pay'))['matched_hosts'] == 0
    assert names(admin, save(admin, 'upper', owner='PAYMENTS'))['matched_hosts'] == 0


def test_asset_fields_combine_with_each_other_and_package_filters(admin):
    a, b, c, d = fleet(admin)
    old = time.time() - 30 * 86400
    add_package(a, 'openssl', since=old); add_package(d, 'openssl', since=old); add_package(b, 'openssl', since=old)
    q = save(admin, 'combined', owner='payments', site='lon1', environment='production', criticality='critical')
    body = names(admin, q)
    assert [h['name'] for h in body['hosts']] == ['alpha'] and body['matched_hosts'] == 1
    body = names(admin, save(admin, 'pkg', site='lon1', package='openssl', overdue_only=True))
    assert [h['name'] for h in body['hosts']] == ['alpha', 'delta']
    assert body['hosts'][0]['matching_packages'][0]['overdue'] is True and body['as_of'] > 0


def test_unset_asset_fields_match_everything_and_stay_out_of_stored_definition(admin):
    fleet(admin)
    q = save(admin, 'all', os='Ubuntu')
    assert q['filter'] == {'os': 'Ubuntu', 'package': '', 'state': '', 'enabled': None, 'updates_only': False, 'overdue_only': False}
    assert names(admin, q)['matched_hosts'] == 5  # deleted server excluded, server with NULL asset included
    stored = save(admin, 'trimmed', owner='  payments  ', criticality='high')['filter']
    assert stored['owner'] == 'payments' and stored['criticality'] == 'high' and 'site' not in stored and 'environment' not in stored
    assert definition(FleetFilter(owner='x')) == definition(FleetFilter()) | {'owner': 'x'}


def test_invalid_asset_values_are_rejected(admin):
    for bad in ({'environment': 'prod'}, {'criticality': 'urgent'}, {'owner': 'x' * 65}, {'site': 'a\x01b'},
                {'owner': 5}, {'tags': ['web']}):
        r = admin.post('/api/fleet/queries', json={'name': 'bad', 'filter': bad})
        assert r.status_code == 422, (bad, r.text)


def test_viewer_runs_but_cannot_save_asset_queries(admin):
    fleet(admin)
    q = save(admin, 'owner', owner='search')
    login_as(admin, 'user-viewer', 'viewer')
    assert [h['name'] for h in names(admin, q)['hosts']] == ['delta']
    assert admin.post('/api/fleet/queries', json={'name': 'v', 'filter': {'owner': 'search'}}).status_code == 403
