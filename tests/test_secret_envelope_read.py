"""#2507: read versioned `mp1:<key_id>:<token>` envelopes alongside legacy bare Fernet tokens.

Read side only (docs/SECRET_CUSTODY.md sections 4.1-4.2, delivery step 3). seal() still
writes bare tokens, an envelope naming the local key reads through every decrypt path, and
an unknown key id or malformed envelope fails closed without trying another key.
"""
import json

import pytest
from cryptography.fernet import Fernet, InvalidToken  # tests are outside the app/ and scripts/ scope

from app import database_config as settings
from app import security
from app import worker_preflight as gate
from app.db import Session, Setting
from app.main import APP_VERSION
from tests.test_secret_custody_routing import (LEGACY_CANARY, LEGACY_KEY, LEGACY_PROFILE, LEGACY_PROFILE_VALUE,
                                               recovery_module)


def env(token, key_id='local-1'):
    return f'mp1:{key_id}:{token}'


MALFORMED = [
    'mp1::{t}',               # empty key id
    'mp1:local-1:',           # missing token
    'mp1:local-1',            # no token separator
    'mp1:bad id:{t}',         # key id outside [A-Za-z0-9._-]
    'mp1:' + 'a' * 65 + ':{t}',  # key id longer than 64
    'mp1:local-1\n:{t}',      # trailing newline must not pass a $-anchored check
    'mp1:local-1:{t}:extra',  # Fernet tokens never contain ':'
    'mp2:local-1:{t}',        # unknown envelope version
    'MP1:local-1:{t}',        # prefix is case-sensitive
    'local-1:{t}',            # no version prefix
]


def test_seal_still_writes_a_bare_legacy_token():
    sealed = security.seal('value')
    assert ':' not in sealed and not sealed.startswith('mp')
    assert security.cipher().decrypt(sealed.encode()) == b'value'
    assert security.envelope_key_id(sealed) == ('local-1', sealed)


def test_local_envelope_and_bare_token_both_unseal():
    sealed = security.seal('secret value')
    assert security.unseal(sealed) == 'secret value'
    assert security.unseal(env(sealed)) == 'secret value'
    assert security.envelope_key_id(env(sealed)) == ('local-1', sealed)


def test_unseal_with_key_reads_a_local_envelope_of_a_legacy_fixture():
    assert security.unseal_with_key(LEGACY_KEY, LEGACY_PROFILE) == json.dumps(LEGACY_PROFILE_VALUE)
    assert security.unseal_with_key(LEGACY_KEY, env(LEGACY_PROFILE)) == json.dumps(LEGACY_PROFILE_VALUE)
    assert security.decrypt_token(security.cipher_for_key(LEGACY_KEY), env(LEGACY_CANARY)) == gate.MARKER


@pytest.mark.parametrize('key_id', ['local-2', 'kms.prod_key-01', 'A' * 64])
def test_unknown_key_id_fails_closed_without_trying_the_local_key(key_id):
    # The token is valid for the local key, so any fallback to it would succeed.
    sealed = security.seal('must not leak')
    key_bytes = security._key()[0]
    for call in (lambda: security.unseal(env(sealed, key_id)),
                 lambda: security.unseal_with_key(key_bytes, env(sealed, key_id)),
                 lambda: security.decrypt_token(security.cipher(), env(sealed, key_id))):
        with pytest.raises(security.SecretKeyUnavailable) as error:
            call()
        assert isinstance(error.value, InvalidToken)
        assert error.value.key_id == key_id and key_id in str(error.value)
        assert key_bytes.decode() not in str(error.value) and 'must not leak' not in str(error.value)
        assert sealed not in str(error.value)


@pytest.mark.parametrize('template', MALFORMED)
def test_malformed_envelopes_fail_closed(template):
    value = template.format(t=security.seal('must not leak'))
    with pytest.raises(security.MalformedEnvelope) as error:
        security.unseal(value)
    assert isinstance(error.value, InvalidToken) and 'must not leak' not in str(error.value)
    with pytest.raises(InvalidToken):
        security.unseal_with_key(security._key()[0], value)


def test_failed_envelope_reads_never_create_or_change_the_key(tmp_path, monkeypatch):
    key = Fernet.generate_key()
    sealed = Fernet(key).encrypt(b'x').decode()
    for value in (env(sealed, 'other'), 'mp2:local-1:' + sealed, 'mp1::' + sealed):
        with pytest.raises(InvalidToken):
            security.unseal_with_key(key, value)
    before = security._key()[0]
    with pytest.raises(InvalidToken):
        security.unseal(env(security.seal('x'), 'other'))
    assert security._key()[0] == before


@pytest.fixture
def profile_dir(monkeypatch, tmp_path):
    (tmp_path / 'secret.key').write_bytes(LEGACY_KEY)
    monkeypatch.setattr(settings, 'data_dir', lambda: tmp_path)
    return tmp_path


def test_database_profile_and_recovery_read_a_local_envelope(profile_dir):
    (profile_dir / 'database-active.json').write_text(json.dumps({'encrypted': env(LEGACY_PROFILE)}))
    assert settings.read_profile('active') == LEGACY_PROFILE_VALUE
    assert recovery_module().active_database_url(profile_dir).database == str(profile_dir / 'fixture.db')


def test_database_profile_with_unknown_key_id_stays_masked(profile_dir):
    (profile_dir / 'database-active.json').write_text(json.dumps({'encrypted': env(LEGACY_PROFILE, 'local-2')}))
    with pytest.raises(ValueError, match='Cannot read encrypted database settings') as error:
        settings.read_profile('active')
    assert error.value.__cause__ is None and LEGACY_KEY.decode() not in str(error.value)
    with pytest.raises(ValueError, match='Cannot read active database profile'):
        recovery_module().active_database_url(profile_dir)
    assert (profile_dir / 'secret.key').read_bytes() == LEGACY_KEY


@pytest.fixture
def canary(admin, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, 'DATA', tmp_path)
    key = tmp_path / 'secret.key'
    key.write_bytes(LEGACY_KEY)
    key.chmod(0o600)

    def store(encrypted):
        with Session() as s:
            row = s.get(Setting, gate.KEY)
            if row:
                s.delete(row)
                s.flush()
            s.add(Setting(key=gate.KEY, value={'format': 1, 'version': APP_VERSION, 'encrypted': encrypted,
                                               'protocol': gate.PROTOCOL,
                                               'requirements': gate.requirements_digest(gate.schema_requirements())}))
            s.commit()
    yield store
    with Session() as s:
        row = s.get(Setting, gate.KEY)
        if row:
            s.delete(row)
            s.commit()


def test_worker_canary_in_a_local_envelope_verifies_and_is_kept(canary):
    canary(env(LEGACY_CANARY))
    assert gate.verify(APP_VERSION) == 'verified'
    gate.publish(APP_VERSION)
    with Session() as s:
        assert s.get(Setting, gate.KEY).value['encrypted'] == env(LEGACY_CANARY)


def test_worker_canary_with_unknown_key_id_refuses_work(canary):
    canary(env(LEGACY_CANARY, 'local-2'))
    with pytest.raises(ValueError, match='preflight failed') as error:
        gate.verify(APP_VERSION)
    assert LEGACY_KEY.decode() not in str(error.value)
    with pytest.raises(security.SecretKeyUnavailable):
        gate.publish(APP_VERSION)  # the controller never repairs or re-seals a canary it cannot read
    with Session() as s:
        assert s.get(Setting, gate.KEY).value['encrypted'] == env(LEGACY_CANARY, 'local-2')
