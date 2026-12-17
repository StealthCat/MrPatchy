"""Offline verification of a single JCat item against operator-pinned certificates."""
import base64
import hashlib
import json
import os
import re
import time
import stat
import subprocess
import zlib

from .firmware_bundle import _invalid_constant, _unique_object

MAX_METADATA = 32 * 1024 * 1024
MAX_SIGNATURE = 1024 * 1024
MAX_CERT = 65536


def _signatures(data, name, digest):
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(data, MAX_SIGNATURE + 1)
    if not decoder.eof or decoder.unused_data not in (b'', b'IHATECDN') or len(raw) > MAX_SIGNATURE:
        raise ValueError
    doc = json.loads(raw.decode('utf8'), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    if not isinstance(doc, dict) or set(doc) != {'JcatVersionMajor', 'JcatVersionMinor', 'Items'}:
        raise ValueError
    version = doc['JcatVersionMajor'], doc['JcatVersionMinor']
    if version != (0, 1) or any(type(n) is not int for n in version) or not isinstance(doc['Items'], list):
        raise ValueError
    item, = doc['Items']
    if (not isinstance(item, dict) or set(item) - {'Id', 'AliasIds', 'Blobs'}
            or not isinstance(item.get('Id'), str) or not item['Id']):
        raise ValueError
    aliases = item.get('AliasIds', [])
    if (not isinstance(aliases, list) or len(aliases) > 8
            or not all(isinstance(v, str) and 0 < len(v) <= 255 and v.isprintable() and v == v.strip()
                       for v in [item['Id'], *aliases])
            or len({item['Id'], *aliases}) != len(aliases) + 1 or name not in [item['Id'], *aliases]):
        raise ValueError
    blobs = item.get('Blobs')
    if not isinstance(blobs, list) or not 1 <= len(blobs) <= 4:
        raise ValueError
    signatures, checksums = [], set()
    for blob in blobs:
        if (not isinstance(blob, dict) or set(blob) - {'Kind', 'Flags', 'Timestamp', 'Data'}
                or type(blob.get('Flags')) is not int or blob['Flags'] != 1
                or type(blob.get('Kind')) is not int or not isinstance(blob.get('Data'), str)):
            raise ValueError
        kind, value = blob['Kind'], blob['Data']
        if kind in checksums:
            raise ValueError
        if kind == 1 and value == digest:
            checksums.add(kind)
            continue
        # Legacy SHA-1 is informational only. Require a matching SHA-256 alongside it.
        if kind == 4 and re.fullmatch('[0-9a-f]{40}', value):
            checksums.add(kind)
            continue
        # Accept one PEM object only. OpenSSL can stop after the first footer.
        if kind != 3 or len(value) > 65536:
            raise ValueError
        lines = value.replace('\r\n', '\n').strip('\n').split('\n')
        if (len(lines) < 3 or lines[0] != '-----BEGIN PKCS7-----'
                or lines[-1] != '-----END PKCS7-----' or not all(lines[1:-1])):
            raise ValueError
        body = ''.join(lines[1:-1]).encode('ascii')
        if base64.b64encode(base64.b64decode(body, validate=True)) != body:
            raise ValueError
        signatures.append(('\n'.join(lines) + '\n').encode('ascii'))
    if not 1 <= len(signatures) <= 2 or (4 in checksums and 1 not in checksums):
        raise ValueError
    return signatures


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
    try:
        key = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except UnsupportedAlgorithm as exc:
        raise ValueError from exc
    return key, cert.public_bytes(serialization.Encoding.PEM), hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class _InvalidDigestLength(Exception):
    """OpenSSL rejected the length of the signed messageDigest attribute."""


def _matches(metadata, signature, pem, deadline):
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
                             stderr=subprocess.PIPE, env={'OPENSSL_CONF': '/dev/null', 'LC_ALL': 'C'},
                             timeout=max(0, deadline - time.monotonic()), pass_fds=(cert.fileno(), content.fileno()), check=False)
    # Report only this fixed reason. Unknown OpenSSL diagnostics stay generic.
    if run.returncode and b':CMS_SignerInfo_verify_content:messagedigest attribute wrong length:' in run.stderr:
        raise _InvalidDigestLength
    return run.returncode == 0


def verify(metadata, catalog, name, signer_path):
    """Report signature evidence only. The caller must independently review the pin."""
    if not 0 < len(metadata) <= MAX_METADATA or not 0 < len(catalog) <= MAX_SIGNATURE:
        return {'status': 'size_limit'}
    digest = hashlib.sha256(metadata).hexdigest()
    try:
        signatures = _signatures(catalog, name, digest)
    except (ValueError, RecursionError, zlib.error):
        return {'status': 'invalid_jcat'}
    if not hasattr(os, 'memfd_create'):
        return {'status': 'verifier_unavailable'}
    try:
        paths = signer_path if isinstance(signer_path, (tuple, list)) else [signer_path]
        if len(paths) != len(signatures):
            return {'status': 'signer_count_mismatch'}
        pins = {}
        for path in paths:
            key, pem, fingerprint = _leaf(path)
            if key in pins:
                return {'status': 'duplicate_signer'}
            pins[key] = (pem, fingerprint)
    except ImportError:
        return {'status': 'verifier_unavailable'}
    except (ValueError, OSError, OverflowError):
        return {'status': 'invalid_signer'}
    try:
        remaining = list(pins.values())
        deadline = time.monotonic() + 10
        for signature in signatures:
            matches = [pin for pin in remaining if _matches(metadata, signature, pin[0], deadline)]
            if len(matches) != 1:
                return {'status': 'verification_failed'}
            remaining.remove(matches[0])
    except _InvalidDigestLength:
        return {'status': 'invalid_signed_digest_length'}
    except (OSError, subprocess.TimeoutExpired):
        return {'status': 'verifier_unavailable'}
    evidence = {'status': 'verified', 'metadata_sha256': digest,
                'jcat_sha256': hashlib.sha256(catalog).hexdigest()}
    fingerprints = sorted(pin[1] for pin in pins.values())
    if len(fingerprints) == 1:
        evidence['signer_sha256'] = fingerprints[0]
    else:
        evidence['signers_sha256'] = fingerprints
    return evidence
