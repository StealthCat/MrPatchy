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
def pytest_collection_modifyitems(config,items):
    """Split whole test files across CI jobs: MRPATCHY_TEST_SHARD=INDEX/TOTAL (1-based).

    Files are balanced greedily by test count; every shard computes the same assignment
    from the same collection, so each file runs in exactly one shard in its original order.
    """
    spec=os.getenv('MRPATCHY_TEST_SHARD','').strip()
    if not spec:return
    try:
        index,total=(int(part) for part in spec.split('/'))
        if not 1<=index<=total:raise ValueError
    except ValueError:raise pytest.UsageError(f'MRPATCHY_TEST_SHARD must be INDEX/TOTAL with 1<=INDEX<=TOTAL, not {spec!r}')
    files={}
    for item in items:files.setdefault(item.nodeid.split('::',1)[0],[]).append(item)
    loads=[0]*total;owner={}
    for name in sorted(files,key=lambda name:(-len(files[name]),name)):
        shard=min(range(total),key=lambda n:(loads[n],n));owner[name]=shard;loads[shard]+=len(files[name])
    keep=[item for item in items if owner[item.nodeid.split('::',1)[0]]==index-1]
    config.hook.pytest_deselected(items=[item for item in items if owner[item.nodeid.split('::',1)[0]]!=index-1])
    items[:]=keep
