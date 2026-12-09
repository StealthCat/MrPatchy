import hashlib
import hmac
import os
import re
import secrets
import threading
from cryptography.fernet import Fernet,InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_KEY_CACHE={}
# The only module that may import cryptography.fernet (#1952, docs/SECRET_CUSTODY.md
# section 4.3). It imports app.db lazily so database_config.read_profile (called while
# app.db builds its engine) and the host-side scripts/recovery.py can use the helpers below.
def _key():
    from .db import DATA
    path=DATA/'secret.key'
    if not path.exists():
        with open(path,'xb') as f: os.chmod(path,0o600); f.write(Fernet.generate_key())
    st=path.stat();stamp=(str(path),st.st_ino,st.st_mtime_ns,st.st_size)
    cached=_KEY_CACHE.get('v')
    if cached and cached[0]==stamp: return cached[1],cached[2]
    key=path.read_bytes();fernet=Fernet(key)
    _KEY_CACHE['v']=(stamp,key,fernet)
    return key,fernet
def cipher(): return _key()[1]
def derive_key(purpose):
    """Purpose-bound subkey (HKDF-SHA256) so the Fernet key itself is never reused as another secret."""
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'mrpatchy:'+purpose.encode()).derive(_key()[0])
# Versioned envelope `mp1:<key_id>:<fernet token>` (docs/SECRET_CUSTODY.md section 4, #2507).
# Read side only: seal() still writes bare Fernet tokens, which read as LEGACY_KEY_ID, so
# stored data and backups are unchanged until a later slice enables envelope writes.
LEGACY_KEY_ID='local-1'
ENVELOPE_PREFIX='mp1:'
_KEY_ID=re.compile(r'[A-Za-z0-9._-]{1,64}')
_ENVELOPE_VERSION=re.compile(r'mp[0-9]+:')
class SecretKeyUnavailable(InvalidToken):
    """An envelope names a key id this process cannot use. Fails closed like a bad token.

    The message names only the key id, never key or secret material. It subclasses
    InvalidToken so every existing decrypt-failure path treats it as undecryptable."""
    def __init__(self,key_id):
        self.key_id=key_id
        super().__init__(f'secret key id {key_id!r} is not available')
class MalformedEnvelope(InvalidToken):
    """A value starts like an envelope but is not a valid `mp1:<key_id>:<token>`."""
def envelope_key_id(value):
    """Return (key_id, fernet_token) for a stored value; a bare Fernet token is LEGACY_KEY_ID.

    Fernet tokens are URL-safe base64 and never contain ':', so any ':' marks an envelope."""
    if ':' not in value: return LEGACY_KEY_ID,value
    if not value.startswith(ENVELOPE_PREFIX):
        raise MalformedEnvelope('unsupported envelope version' if _ENVELOPE_VERSION.match(value) else 'malformed envelope')
    key_id,sep,token=value[len(ENVELOPE_PREFIX):].partition(':')
    if not sep or not _KEY_ID.fullmatch(key_id) or not token or ':' in token: raise MalformedEnvelope('malformed envelope')
    return key_id,token
def _legacy_token(value):
    key_id,token=envelope_key_id(value)
    # Only the local-file provider exists (section 3). Never try another key for an unknown id.
    if key_id!=LEGACY_KEY_ID: raise SecretKeyUnavailable(key_id)
    return token
def seal(value): return cipher().encrypt(value.encode()).decode()
def unseal(value): return cipher().decrypt(_legacy_token(value).encode()).decode()
def cipher_for_key(key):
    """Fernet for caller-read key bytes; never reads, creates or caches secret.key."""
    return Fernet(key)
def decrypt_token(cipher,value):
    """Raw plaintext bytes from a legacy token or mp1:local-1 envelope with a caller's cipher.

    The cipher must hold the local-1 key (the worker preflight canary's private key file)."""
    return cipher.decrypt(_legacy_token(value).encode())
def unseal_with_key(key,value):
    """Decrypt with caller-read key bytes (database profiles, recovery); key is the local-1 key."""
    return cipher_for_key(key).decrypt(_legacy_token(value).encode()).decode()
SCRYPT_N,SCRYPT_R,SCRYPT_P=2**17,8,1
_KDF_SLOTS=threading.BoundedSemaphore(int(os.getenv('KDF_CONCURRENCY','4')))
def _scrypt(password,salt,n,r,p):
    # Bound aggregate KDF memory/CPU: at most KDF_CONCURRENCY hashes (~128 MiB each at N=2^17) run at once.
    with _KDF_SLOTS: return hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=n,r=r,p=p,maxmem=128*n*r+(1<<22)).hex()
def password_hash(password,salt=None):
    salt=salt or secrets.token_hex(16)
    return f'scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt}${_scrypt(password,salt,SCRYPT_N,SCRYPT_R,SCRYPT_P)}'
_SUPPORTED_COSTS={(16384,8,1),(SCRYPT_N,SCRYPT_R,SCRYPT_P)}
def _hex(value,max_len):
    if not (2<=len(value)<=max_len) or len(value)%2 or not all(c in '0123456789abcdefABCDEF' for c in value): raise ValueError('bad hex')
    return value
def _parse(value):
    """Return (n,r,p,salt,digest); legacy 'salt:digest' hashes used n=16384,r=8,p=1.
    Unsupported cost tuples and malformed salt/digest raise ValueError before any scrypt work starts."""
    if value.startswith('scrypt$'):
        _,n,r,p,salt,digest=value.split('$');cost=(int(n),int(r),int(p))
    else:
        salt,digest=value.split(':');cost=(16384,8,1)
    if cost not in _SUPPORTED_COSTS: raise ValueError('unsupported scrypt cost')
    return (*cost,_hex(salt,64),_hex(digest,128))
def verify(password,value):
    try:n,r,p,salt,digest=_parse(value);computed=_scrypt(password,salt,n,r,p)
    except (ValueError,TypeError):return False
    return hmac.compare_digest(computed,digest)
def needs_rehash(value):
    try:return _parse(value)[:3]!=(SCRYPT_N,SCRYPT_R,SCRYPT_P)
    except (ValueError,TypeError):return False
def token_hash(token): return hashlib.sha256(token.encode()).hexdigest()
