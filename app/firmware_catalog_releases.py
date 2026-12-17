"""Read exact release bindings from already signature-checked AppStream XML."""
import re
import zlib
from xml.parsers import expat
from xml.etree.ElementTree import TreeBuilder

GUID = re.compile(r'[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_~-]{0,127}')
MAX_XML = 32 * 1024 * 1024
MAX_ELEMENTS = 400000
MAX_COMPONENT_ELEMENTS = 8192


def _reject(*args):
    raise ValueError


def _parse(raw, index):
    if raw.startswith(b'\x28\xb5\x2f\xfd'):
        try:
            from compression import zstd
        except ImportError as exc:
            raise ValueError from exc
        try:
            decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 25})
            raw = decoder.decompress(raw, MAX_XML + 1)
        except zstd.ZstdError as exc:
            raise ValueError from exc
        if not decoder.eof or decoder.unused_data:
            raise ValueError
    elif raw.startswith(b'\x1f\x8b'):
        decoder = zlib.decompressobj(31)
        raw = decoder.decompress(raw, MAX_XML + 1)
        if not decoder.eof or decoder.unused_data:
            raise ValueError
    if len(raw) > MAX_XML:
        raise ValueError
    # Build only one component at a time and retain matches for requested IDs.
    builder = None
    depth = count = component_start = 0

    def start(name, attrs):
        nonlocal depth, count, builder, component_start
        count += 1
        depth += 1
        if (depth > 24 or count > MAX_ELEMENTS or len(attrs) > 32 or len(name) > 128
                or ':' in name or any(k.startswith('xmlns') or len(k) > 128 or len(v) > 4096
                                      for k, v in attrs.items())):
            raise ValueError
        if depth == 1 and name != 'components':
            raise ValueError
        if depth == 2:
            if name != 'component':
                raise ValueError
            component_start = count
            builder = TreeBuilder()
        if builder is not None:
            if count - component_start >= MAX_COMPONENT_ELEMENTS:
                raise ValueError
            builder.start(name, attrs)

    def end(name):
        nonlocal depth, builder
        if builder is not None:
            builder.end(name)
            if depth == 2:
                component = builder.close()
                builder = None
                if component.get('type') == 'firmware':
                    for release in component.iterfind('releases/release'):
                        key = release.get('id')
                        if key in index and len(index[key]) < 2:
                            index[key].append((component, release))
        depth -= 1

    def data(text):
        if builder is not None:
            builder.data(text)

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = _reject
    parser.ExternalEntityRefHandler = parser.ProcessingInstructionHandler = _reject
    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = data
    parser.Parse(raw, True)


def _requirements(component):
    declared = []
    other = component.find('suggests') is not None or component.find('recommends') is not None
    for rule in component.iterfind('requires/*'):
        key = (rule.text or '').strip()
        compare, version = rule.get('compare'), rule.get('version', '')
        if (rule.tag != 'firmware' or len(rule) or not GUID.fullmatch(key)
                or set(rule.attrib) != {'compare', 'version'} or len(declared) >= 32
                or compare not in ('eq', 'ne', 'lt', 'le', 'gt', 'ge') or not VERSION.fullmatch(version)):
            other = True
            continue
        declared.append({'guid': key.lower(), 'compare': compare, 'version': version})
    return declared, other


def _match(item, candidates, target):
    result = {'path': item['path']}
    if len(candidates) != 1:
        return dict(result, status='ambiguous_release' if candidates else 'missing_release')
    component, release = candidates[0]
    if release.get('version') != item['release_version']:
        return dict(result, status='version_mismatch')
    checks = release.findall("checksum[@target='container'][@type='sha256']")
    groups = release.findall('artifacts')
    if groups:
        if len(groups) != 1 or len(groups[0]) != 1 or release.find("checksum[@target='container']") is not None:
            return dict(result, status='unconfirmed_container')
        artifact = groups[0][0]
        filenames = artifact.findall('filename')
        if (artifact.tag != 'artifact' or artifact.get('type') != 'binary' or len(filenames) != 1
                or len(filenames[0]) or not (filenames[0].text or '').lower().endswith('.cab')):
            return dict(result, status='unconfirmed_container')
        checks = artifact.findall("checksum[@type='sha256']")
        if any(node.get('target', 'container') != 'container' for node in checks):
            return dict(result, status='unconfirmed_container')
    if len(checks) != 1 or len(checks[0]) or (checks[0].text or '').strip().lower() != item['sha256']:
        return dict(result, status='unconfirmed_container')
    provided = {node.text.strip().lower() for node in component.iterfind("provides/firmware[@type='flashed']")
                if not len(node) and node.text and GUID.fullmatch(node.text.strip())}
    if target not in provided:
        return dict(result, status='target_mismatch')
    requirements, other = _requirements(component)
    return dict(result, status='matched', firmware_requirements=requirements,
                other_requirements=other, requirements_evaluated=False)


def compare(raw, artifacts, guid):
    """Match one externally supplied target GUID, never the manifest's compatibility claims."""
    if not isinstance(guid, str) or not GUID.fullmatch(guid):
        return {'status': 'invalid_target'}
    index = {item['release_id']: [] for item in artifacts}
    try:
        _parse(raw, index)
    except (ValueError, LookupError, expat.ExpatError, zlib.error):
        return {'status': 'invalid_metadata'}
    rows = [_match(item, index[item['release_id']], guid.lower()) for item in artifacts]
    matched = bool(rows) and all(row['status'] == 'matched' for row in rows)
    return {'status': 'matched' if matched else 'unconfirmed', 'target_guid': guid.lower(), 'artifacts': rows}
