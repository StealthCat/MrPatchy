import os
import tempfile
os.environ['DATA_DIR']=tempfile.mkdtemp(prefix='mrpatchy-tests-')
os.environ['DATABASE_URL']=os.getenv('TEST_DATABASE_URL','sqlite:///'+os.environ['DATA_DIR']+'/test.db')
os.environ['ADMIN_PASSWORD']='test-password-long-enough'
os.environ['COOKIE_SECURE']='false'
os.environ['DISABLE_SCHEDULER']='1'
import sys
import types
try:
    import imghdr  # noqa: F401
except ModuleNotFoundError:
    # PGPy (test-only signing fixtures) imports imghdr, removed in Python 3.13 (PEP 594).
    # It only uses imghdr.what() to sniff photo user IDs, which the fixtures never contain.
    _imghdr=types.ModuleType('imghdr');_imghdr.what=lambda file,h=None:None
    sys.modules['imghdr']=_imghdr
import pytest
from fastapi.testclient import TestClient
from app.main import app,login_attempts
from app.db import Base,engine
from tests.pricing_catalog import pin_fresh_pricing_catalog
@pytest.fixture(autouse=True)
def fresh_pricing_catalog(request):
    """Keep capped-AI tests independent of the bundled catalog's calendar expiry.

    Expiry/staleness tests keep working because they derive their clocks from
    ai_pricing.VERIFIED_AT/EXPIRES_AT. Mark a test `bundled_pricing_catalog` to see the
    unmodified bundled window instead. A private MonkeyPatch (not the `monkeypatch`
    fixture) keeps the test's own patches torn down before app/client fixtures exit.
    """
    if request.node.get_closest_marker('bundled_pricing_catalog'):
        yield;return
    with pytest.MonkeyPatch.context() as patch:
        pin_fresh_pricing_catalog(patch)
        yield
@pytest.fixture(autouse=True)
def no_package_owner_transport():
    """AI pipeline tests count every SSH request; ownership hints are off unless a test injects a transport."""
    from app import repository_verification
    def disabled(*args,**kwargs):raise RuntimeError('package-owners transport disabled in tests')
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(repository_verification,'target_call',lambda:disabled)
        repository_verification._owner_cache.clear();repository_verification._owner_failures.clear()
        yield
def pytest_configure(config):
    config.addinivalue_line('markers','bundled_pricing_catalog: use the unmodified bundled AI price-catalog validity window')
@pytest.fixture
def client():
    login_attempts.clear()
    Base.metadata.drop_all(engine)
    with TestClient(app) as c: yield c
@pytest.fixture
def admin(client):
    result=client.post('/api/login',json={'password':os.environ['ADMIN_PASSWORD']})
    assert result.status_code==200
    client.headers['X-CSRF-Token']=result.json()['csrf']
    return client


# Approximate extra MySQL call time in seconds, based on repeat appearances in
# hosted --durations output (#1583). Bootstrap cost is weighted separately.
MYSQL_SLOW_CALL_SECONDS = {
    'tests/test_ai_benchmark_mysql.py': 115,
    'tests/test_ai_benchmark_control_mode.py': 80,
    'tests/test_ai_claims_cap_contention_acceptance.py': 45,
    'tests/test_login_audit.py': 40,
    'tests/test_fleet_updates.py': 25,
    'tests/test_review_remediation.py': 20,
    'tests/test_ai_budget_lease_acceptance.py': 15,
}


def pytest_collection_modifyitems(config,items):
    """Assign whole files to deterministic shards, preserving order within each shard.

    MRPATCHY_TEST_SHARD is INDEX/TOTAL (1-based). The MySQL estimate weights
    repeated application/database setup and measured slow calls. Other backends
    retain count-based assignment. Every shard uses the same collection.
    """
    spec=os.getenv('MRPATCHY_TEST_SHARD','').strip()
    if not spec:return
    try:
        index,total=(int(part) for part in spec.split('/'))
        if not 1<=index<=total:raise ValueError
    except ValueError:raise pytest.UsageError(f'MRPATCHY_TEST_SHARD must be INDEX/TOTAL with 1<=INDEX<=TOTAL, not {spec!r}')
    mysql=engine.dialect.name in ('mysql','mariadb')
    weights={}
    for item in items:
        name=item.nodeid.split('::',1)[0]
        # Units are roughly tenths of a second. The client fixture recreates
        # the database and application for each test that uses it.
        setup_cost=18 if mysql and 'client' in item.fixturenames else 0
        admin_cost=3 if mysql and 'admin' in item.fixturenames else 0
        if name not in weights:
            weights[name]=10*MYSQL_SLOW_CALL_SECONDS.get(name,0) if mysql else 0
        weights[name]+=1+setup_cost+admin_cost
    loads=[0]*total;owner={}
    for name in sorted(weights,key=lambda name:(-weights[name],name)):
        shard=min(range(total),key=lambda n:(loads[n],n))
        owner[name]=shard
        loads[shard]+=weights[name]
    keep=[item for item in items if owner[item.nodeid.split('::',1)[0]]==index-1]
    config.hook.pytest_deselected(items=[item for item in items if owner[item.nodeid.split('::',1)[0]]!=index-1])
    items[:]=keep
