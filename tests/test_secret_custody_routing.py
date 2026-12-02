"""#1952: every Fernet use goes through app/security.py, with no format, key or behavior change."""
import ast
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.fernet import Fernet  # tests are outside the app/ and scripts/ scope

from app import database_config as settings
from app import security
from app import worker_preflight as gate
from app.db import Session, Setting
from app.main import APP_VERSION

ROOT = Path(__file__).resolve().parents[1]

# Fixtures sealed before #1952 with a plain Fernet(secret.key), the construction every
# old call site used. They must still decrypt through the routed helpers.
LEGACY_KEY = b'sg5kliuR7Sp6t7qgMejJB2eEjWWeb5cQR4UHo9UxbsE='
LEGACY_PROFILE = ('gAAAAABrD-gd3GCnkSs-4XrmiZXLxxPlSPVVlSAP-Pvu5GFtD95nwE2KzPemcTSpHLrpSbo3FR6fvt0Bmn'
                  'ePS1yxIJ9P35XB06NyJ_rVfAvOL5b-6UWAMfP5wp-3uPE9bLxCa1YbRdxz')
LEGACY_PROFILE_VALUE = {'url': 'sqlite:////data/fixture.db'}
LEGACY_CANARY = ('gAAAAABrD-gd7uas9aOnqHhEXhHd-KkYFYFSkGIR1TLbgLoe25lhLYC_dhtPrSHF5a_ev7wUP1NtDT8NwAy'
                 'UpRgNvekxAX2tr_BhZm10jV-E2eqKH2W0J4Vcbj-1sQVxPonQHQp99NN0')


def fernet_imports(path):
    found = []
    for node in ast.walk(ast.parse(path.read_text(), str(path))):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names if alias.name.startswith('cryptography.fernet')]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.startswith('cryptography.fernet'):
                found.append(node.module)
            elif node.module == 'cryptography' and any(alias.name == 'fernet' for alias in node.names):
                found.append('cryptography.fernet')
    return found


def test_only_security_module_imports_fernet():
    offenders = {}
    for path in sorted([*ROOT.joinpath('app').rglob('*.py'), *ROOT.joinpath('scripts').rglob('*.py')]):
        if path == ROOT / 'app' / 'security.py':
            continue
        if found := fernet_imports(path):
            offenders[str(path.relative_to(ROOT))] = found
    assert offenders == {}
    assert fernet_imports(ROOT / 'app' / 'security.py') == ['cryptography.fernet']


def test_static_check_detects_each_import_form(tmp_path):
    for source in ('import cryptography.fernet', 'from cryptography.fernet import Fernet',
                   'from cryptography import fernet', 'def f():\n    from cryptography.fernet import MultiFernet'):
        path = tmp_path / 'probe.py'
        path.write_text(source + '\n')
        assert fernet_imports(path), source
    (tmp_path / 'probe.py').write_text('from cryptography.hazmat.primitives import hashes\n')
    assert fernet_imports(tmp_path / 'probe.py') == []


@pytest.fixture
def legacy_profiles(monkeypatch, tmp_path):
    (tmp_path / 'secret.key').write_bytes(LEGACY_KEY)
    (tmp_path / 'database-active.json').write_text(json.dumps({'encrypted': LEGACY_PROFILE}))
    monkeypatch.setattr(settings, 'data_dir', lambda: tmp_path)
    return tmp_path


def test_legacy_database_profile_still_decrypts(legacy_profiles):
    assert settings.read_profile('active') == LEGACY_PROFILE_VALUE
    # Rewritten profiles stay bare Fernet tokens readable by a plain Fernet(secret.key).
    assert Fernet(LEGACY_KEY).decrypt(LEGACY_PROFILE.encode()) == json.dumps(LEGACY_PROFILE_VALUE).encode()


def test_profile_read_never_creates_a_key_and_masks_errors(legacy_profiles):
    (legacy_profiles / 'secret.key').unlink()
    with pytest.raises(ValueError, match='Cannot read encrypted database settings') as error:
        settings.read_profile('active')
    assert error.value.__cause__ is None and not (legacy_profiles / 'secret.key').exists()
    other = Fernet.generate_key()
    (legacy_profiles / 'secret.key').write_bytes(other)
    with pytest.raises(ValueError, match='Cannot read encrypted database settings') as error:
        settings.read_profile('active')
    assert other.decode() not in str(error.value) and LEGACY_KEY.decode() not in str(error.value)
    assert (legacy_profiles / 'secret.key').read_bytes() == other


def recovery_module():
    spec = importlib.util.spec_from_file_location('recovery_1952', ROOT / 'scripts' / 'recovery.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_recovery_reads_a_legacy_bundle_profile(legacy_profiles):
    url = recovery_module().active_database_url(legacy_profiles)
    assert url.database == str(legacy_profiles / 'fixture.db')


def test_recovery_masks_wrong_key(legacy_profiles):
    other = Fernet.generate_key()
    (legacy_profiles / 'secret.key').write_bytes(other)
    with pytest.raises(ValueError, match='Cannot read active database profile') as error:
        recovery_module().active_database_url(legacy_profiles)
    assert error.value.__cause__ is None and other.decode() not in str(error.value)


def test_recovery_runs_from_the_checkout_without_importing_app(tmp_path):
    """The host-side script loads app/security.py by path; it must not start app.db or need the package."""
    (tmp_path / 'secret.key').write_bytes(LEGACY_KEY)
    (tmp_path / 'database-active.json').write_text(json.dumps({'encrypted': LEGACY_PROFILE}))
    probe = (
        'import importlib.util,sys\n'
        f'spec=importlib.util.spec_from_file_location("recovery",{str(ROOT / "scripts" / "recovery.py")!r})\n'
        'm=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)\n'
        f'print(m.active_database_url({str(tmp_path)!r}).database)\n'
        'print(sorted(name for name in sys.modules if name=="app" or name.startswith("app.")))\n')
    env = {key: value for key, value in os.environ.items() if key not in ('PYTHONPATH', 'DATA_DIR', 'DATABASE_URL')}
    result = subprocess.run([sys.executable, '-I', '-c', probe], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [str(tmp_path / 'fixture.db'), '[]']


@pytest.fixture
def legacy_canary(admin, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, 'DATA', tmp_path)
    key = tmp_path / 'secret.key'
    key.write_bytes(LEGACY_KEY)
    key.chmod(0o600)
    with Session() as s:
        row = s.get(Setting, gate.KEY)
        if row:
            s.delete(row)
        s.add(Setting(key=gate.KEY, value={'format': 1, 'version': APP_VERSION, 'encrypted': LEGACY_CANARY,
                                           'protocol': gate.PROTOCOL,
                                           'requirements': gate.requirements_digest(gate.schema_requirements())}))
        s.commit()
    yield key
    with Session() as s:
        row = s.get(Setting, gate.KEY)
        if row:
            s.delete(row)
            s.commit()


def test_legacy_worker_canary_still_verifies(legacy_canary):
    assert gate.local_cipher().decrypt(LEGACY_CANARY.encode()) == gate.MARKER
    assert gate.verify(APP_VERSION) == 'verified'
    gate.publish(APP_VERSION)
    with Session() as s:
        assert s.get(Setting, gate.KEY).value['encrypted'] == LEGACY_CANARY
    assert legacy_canary.read_bytes() == LEGACY_KEY


def test_worker_key_checks_still_apply_and_never_generate(legacy_canary):
    legacy_canary.chmod(0o644)
    with pytest.raises(ValueError, match='private regular file'):
        gate.local_cipher()
    legacy_canary.chmod(0o600)
    legacy_canary.write_bytes(LEGACY_KEY + b'\n')
    with pytest.raises(ValueError, match='private regular file'):
        gate.local_cipher()
    legacy_canary.unlink()
    with pytest.raises(ValueError, match='preflight failed') as error:
        gate.verify(APP_VERSION)
    assert LEGACY_KEY.decode() not in str(error.value)
    assert not legacy_canary.exists()


def test_key_helpers_do_not_touch_the_runtime_key(tmp_path, monkeypatch):
    """cipher_for_key/unseal_with_key use caller bytes only; they never read, create or cache secret.key."""
    before = dict(security._KEY_CACHE)
    assert security.unseal_with_key(LEGACY_KEY, LEGACY_PROFILE) == json.dumps(LEGACY_PROFILE_VALUE)
    assert security.cipher_for_key(LEGACY_KEY).decrypt(LEGACY_CANARY.encode()) == gate.MARKER
    assert security._KEY_CACHE == before
    with pytest.raises(Exception):
        security.cipher_for_key(b'x' * 44)
