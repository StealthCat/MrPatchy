"""Offline verification of a single JCat item against an operator-pinned leaf."""
import hashlib
import json
import os
import stat
import subprocess
import zlib

from .firmware_bundle import _invalid_constant, _unique_object

MAX_METADATA = 32 * 1024 * 1024
MAX_SIGNATURE = 1024 * 1024
MAX_CERT = 65536


def _signature(data, name, digest):
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(data, MAX_SIGNATURE + 1)
    if not decoder.eof or decoder.unused_data or len(raw) > MAX_SIGNATURE:
        raise ValueError
    doc = json.loads(raw.decode('utf8'), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    if not isinstance(doc, dict) or set(doc) != {'JcatVersionMajor', 'JcatVersionMinor', 'Items'}:
        raise ValueError
    version = doc['JcatVersionMajor'], doc['JcatVersionMinor']
    if version != (0, 1) or any(type(n) is not int for n in version) or not isinstance(doc['Items'], list):
        raise ValueError
    item, = doc['Items']
    if not isinstance(item, dict) or set(item) != {'Id', 'Blobs'} or item['Id'] != name:
        raise ValueError
    blobs = item['Blobs']
    if not isinstance(blobs, list) or not 1 <= len(blobs) <= 2:
        raise ValueError
    signature = None
    for blob in blobs:
        if (not isinstance(blob, dict) or set(blob) - {'Kind', 'Flags', 'Timestamp', 'Data'}
                or type(blob.get('Flags')) is not int or blob['Flags'] != 1
                or type(blob.get('Kind')) is not int or not isinstance(blob.get('Data'), str)):
            raise ValueError
        if blob['Kind'] == 1 and blob['Data'] == digest:
            continue
        if blob['Kind'] != 3 or signature is not None:
            raise ValueError
        signature = blob['Data'].strip()
    if (not signature or len(signature) > 65536 or not signature.startswith('-----BEGIN PKCS7-----')
            or not signature.endswith('-----END PKCS7-----') or signature.count('-----BEGIN') != 1):
        raise ValueError
    return signature.encode('ascii') + b'\n'


def _leaf(path):
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError
        raw = f.read(MAX_CERT + 1)
    if len(raw) > MAX_CERT or raw.count(b'-----BEGIN') != 1:
        raise ValueError
    cert = x509.load_pem_x509_certificate(raw)
    try:
        if (cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature):
            raise ValueError
    except (x509.ExtensionNotFound, x509.DuplicateExtension, x509.UnsupportedGeneralNameType, UnsupportedAlgorithm) as exc:
        raise ValueError from exc
    try:
        if ExtendedKeyUsageOID.CODE_SIGNING not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError
    except x509.ExtensionNotFound:
        pass
    return cert.public_bytes(serialization.Encoding.PEM), hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def verify(metadata, catalog, name, signer_path):
    """Report signature evidence only. The caller must independently review the pin."""
    if not 0 < len(metadata) <= MAX_METADATA or not 0 < len(catalog) <= MAX_SIGNATURE:
        return {'status': 'size_limit'}
    digest = hashlib.sha256(metadata).hexdigest()
    try:
        signature = _signature(catalog, name, digest)
    except (ValueError, RecursionError, zlib.error):
        return {'status': 'invalid_jcat'}
    if not hasattr(os, 'memfd_create'):
        return {'status': 'verifier_unavailable'}
    try:
        pem, pin = _leaf(signer_path)
    except ImportError:
        return {'status': 'verifier_unavailable'}
    except (ValueError, OSError, OverflowError):
        return {'status': 'invalid_signer'}
    try:
        # Only canonicalized pin bytes are eligible to supply the signer.
        # Never search the CMS certificate bag or system CA directories.
        with os.fdopen(os.memfd_create('pin'), 'w+b') as cert, os.fdopen(
                os.memfd_create('catalog'), 'w+b') as content:
            cert.write(pem)
            cert.seek(0)
            content.write(metadata)
            content.seek(0)
            pin_path = f'/proc/self/fd/{cert.fileno()}'
            command = ['/usr/bin/openssl', 'cms', '-verify', '-binary', '-inform', 'PEM',
                       '-nointern', '-certfile', pin_path, '-CAfile', pin_path,
                       '-partial_chain', '-no-CAstore', '-no-CApath', '-purpose', 'any',
                       '-auth_level', '2', '-content', f'/proc/self/fd/{content.fileno()}']
            run = subprocess.run(command, input=signature, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env={'OPENSSL_CONF': '/dev/null'},
                                 timeout=10, pass_fds=(cert.fileno(), content.fileno()), check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {'status': 'verifier_unavailable'}
    if run.returncode:
        return {'status': 'verification_failed'}
    return {'status': 'verified', 'signer_sha256': pin, 'metadata_sha256': digest,
            'jcat_sha256': hashlib.sha256(catalog).hexdigest()}
