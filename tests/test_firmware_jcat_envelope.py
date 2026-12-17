"""Portable JCat framing checks. The synthetic base64 payload is not signed."""
import gzip
import json

import pytest

from app import firmware_catalog_signature as catalog

NAME = 'firmware.xml.zst'
PEM = '-----BEGIN PKCS7-----\nQUJD\nRA==\n-----END PKCS7-----\n'


def sample(data=PEM, identifier='versioned.xml.zst', aliases=(NAME,)):
    item = {'Id': identifier, 'AliasIds': aliases, 'Blobs': [{'Kind': 3, 'Flags': 1, 'Data': data}]}
    return gzip.compress(json.dumps({'JcatVersionMajor': 0, 'JcatVersionMinor': 1, 'Items': [item]}).encode())


@pytest.mark.parametrize('end', ['\n', '\r\n'])
def test_single_envelope_preserves_contents(end):
    raw = sample(PEM.replace('\n', end)) + b'IHATECDN'
    assert catalog._signatures(raw, NAME, '') == [PEM.encode()]
    assert catalog._signatures(raw, 'versioned.xml.zst', '') == [PEM.encode()]


@pytest.mark.parametrize('data', [
    PEM + 'ignored\n-----END PKCS7-----', PEM + PEM, PEM.replace('RA==', 'RB=='),
    PEM.replace('RA==', 'RA==='), PEM.replace('QUJD', 'QU!D'), PEM.replace('QUJD', ''),
    PEM.replace('QUJD', 'QUJD\x00'), PEM.replace('\n', '\r'), PEM.replace('QUJD', 'QUJD\n\n'),
])
def test_invalid_envelope_fails_before_signer_lookup(data):
    assert catalog.verify(b'xml', sample(data), NAME, None) == {'status': 'invalid_jcat'}


@pytest.mark.parametrize('identifier,aliases', [
    ('x', [NAME, 'x']), ('x', [NAME, 'y', 'y']), ('x', [NAME, 'y\x00']), ('x\n', [NAME]),
    ('x' * 256, [NAME]), (NAME, [' alias']), (NAME, [[]]), ('x', ['y']),
])
def test_invalid_or_ambiguous_catalog_identity(identifier, aliases):
    raw = sample(identifier=identifier, aliases=aliases)
    assert catalog.verify(b'xml', raw, NAME, None) == {'status': 'invalid_jcat'}
