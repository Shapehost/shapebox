"""Offline cross-check of reviewed browser sources and format 4 archive entries.

The caller authenticates the manifest and archive, compares public files with
Git at the manifest commit and checks LICENSE and NOTICE against the manifest.
"""
import hashlib
import json
import re

REPOSITORY = 'https://github.com/Shapehost/shapebox'
VENDOR = 'internal/httpapi/vendor/'
NOVNC = VENDOR + 'novnc/'
RFB = NOVNC + 'core/rfb.js'
PROVENANCE = NOVNC + 'provenance.json'
# Review the patch set again when changing the upstream noVNC release.
UPSTREAM = 'c46dfefbf869eda0c6d06c5dd86c42e96fc8a77c125e91599a2cdf3841261564'
LICENCES = {
    NOVNC + 'LICENSE.txt': ('noVNC', 'MPL-2.0'),
    NOVNC + 'vendor/pako/LICENSE': ('pako', 'MIT'),
    VENDOR + 'xterm-LICENSE': ('@xterm/xterm', 'MIT'),
    VENDOR + 'addon-fit-LICENSE': ('@xterm/addon-fit', 'MIT'),
}
XTERM_MANIFEST = VENDOR + 'manifest.json'
PAKO_README = NOVNC + 'vendor/pako/README.md'
PUBLIC_PATHS = ('LICENSE', 'NOTICE', PROVENANCE, RFB, *LICENCES, XTERM_MANIFEST, PAKO_README)
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+'
XTERM_FILES = {
    'xterm.js': '@xterm/xterm',
    'xterm.css': '@xterm/xterm',
    'xterm-LICENSE': '@xterm/xterm',
    'addon-fit.js': '@xterm/addon-fit',
    'addon-fit-LICENSE': '@xterm/addon-fit',
}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError('non-finite JSON number')


def _document(data):
    try:
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
    except RecursionError as exc:
        raise ValueError('JSON nesting too deep') from exc
    if not isinstance(doc, dict):
        raise ValueError('expected JSON object')
    return doc


def _index(rows, key):
    if not isinstance(rows, list):
        raise ValueError('missing SPDX entries')
    result = {}
    for row in rows:
        name = row.get(key) if isinstance(row, dict) else None
        if not isinstance(name, str) or not name or name in result:
            raise ValueError('invalid or duplicate SPDX ' + key)
        result[name] = row
    return result


def _check_patch(public, hashes):
    provenance = _document(public[PROVENANCE])
    patches = provenance.get('local_patches')
    if (provenance.get('project') != 'noVNC' or provenance.get('version') != '1.7.0'
            or not isinstance(patches, list) or len(patches) != 1
            or not isinstance(patches[0], dict) or patches[0].get('file') != 'core/rfb.js'):
        raise ValueError('review changed noVNC patch scope')
    patch = patches[0]
    if (patch.get('upstream_sha256') != UPSTREAM or hashes[RFB] == UPSTREAM
            or patch.get('patched_sha256') != hashes[RFB]):
        raise ValueError('noVNC patch digest mismatch')
    files = provenance.get('files')
    for path, digest in hashes.items():
        if path.startswith(NOVNC) and (
                not isinstance(files, dict) or files.get(path[len(NOVNC):]) != digest):
            raise ValueError('noVNC provenance file digest mismatch')


def _source_versions(public, hashes):
    # The notice and SPDX document share a producer. Use the same reviewed
    # source records it reads, independently of both generated outputs.
    if max(len(public[XTERM_MANIFEST]), len(public[PAKO_README])) > 65536:
        raise ValueError('oversized browser version source')
    readme = public[PAKO_README].decode('utf-8')
    match = re.search(r'^https://github\.com/nodeca/pako, based on pako version ('
                      + VERSION + r')\.$', readme, re.MULTILINE)
    if not match or readme.count('based on pako version') != 1:
        raise ValueError('missing or ambiguous pako version')
    versions = {'pako': match[1], 'noVNC': '1.7.0'}
    manifest = _document(public[XTERM_MANIFEST])
    if manifest.keys() != XTERM_FILES.keys():
        raise ValueError('review changed xterm manifest scope')
    for name, package in XTERM_FILES.items():
        row = manifest[name]
        if not isinstance(row, dict) or row.get('package') != package:
            raise ValueError('unexpected xterm package')
        version, digest = row.get('version'), row.get('sha256')
        if (not isinstance(version, str) or not re.fullmatch(VERSION, version)
                or versions.get(package, version) != version):
            raise ValueError('missing or inconsistent xterm version')
        if (not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                or hashes.get(VENDOR + name, digest) != digest):
            raise ValueError('xterm manifest digest mismatch')
        versions[package] = version
        hashes[VENDOR + name] = digest
    return versions


def check_notices(commit: str, public: dict[str, bytes], notices: bytes, spdx: bytes) -> dict:
    """Check THIRD_PARTY_NOTICES and control-plane SPDX against public bytes."""
    if not isinstance(commit, str) or not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('expected full source commit')
    if (not isinstance(public, dict) or set(public) != set(PUBLIC_PATHS)
            or not all(isinstance(data, bytes) and data.strip()
                       for data in (*public.values(), notices, spdx))):
        raise ValueError('missing or unexpected source or archive inputs')
    if (REPOSITORY.encode() not in public['NOTICE'].splitlines()
            or RFB.encode() not in public['NOTICE']):
        raise ValueError('missing public source reference in NOTICE')
    link = f'{REPOSITORY}/blob/{commit}/{RFB}'
    lines = notices.split(b'\n')
    references = [line for line in lines if RFB.encode() in line or (REPOSITORY + '/blob/').encode() in line]
    if (not lines[0].endswith(f' (source commit {commit})'.encode())
            or references != [link.encode()]):
        raise ValueError('expected one exact source commit link in THIRD_PARTY_NOTICES')

    hashes = {path: hashlib.sha256(public[path]).hexdigest() for path in (RFB, *LICENCES, PAKO_README)}
    _check_patch(public, hashes)
    doc = _document(spdx)
    packages = _index(doc.get('packages'), 'name')
    binary = packages.get('bin/control-plane', {})
    source = binary.get('sourceInfo')
    if (doc.get('spdxVersion') != 'SPDX-2.3' or not isinstance(source, str)
            or f' built from source commit {commit} with ' not in source):
        raise ValueError('control-plane SPDX source mismatch')
    versions = _source_versions(public, hashes)
    for component, version in versions.items():
        if packages.get(component, {}).get('versionInfo') != version:
            raise ValueError('control-plane SPDX release mismatch for ' + component)
    files = _index(doc.get('files'), 'fileName')
    for path, digest in hashes.items():
        if files.get('./' + path, {}).get('checksums') != [
                {'algorithm': 'SHA256', 'checksumValue': digest}]:
            raise ValueError('control-plane SPDX digest mismatch for ' + path)

    # Match the attribution and the verbatim text as one block. The producer
    # appends one LF only when the original licence lacks a final LF.
    rule = b'=' * 78 + b'\n'
    # A second heading can contradict the correct block, including in a
    # group shared with unrelated packages. Inspect only attribution rows,
    # leaving verbatim licence text and the component inventory alone.
    browser_names = {name.encode() for name in versions}
    attributed = set()
    for group in notices.split(rule + b'Applies to:\n')[1:]:
        for row in group.partition(rule)[0].splitlines():
            fields = row.split(None, 1)
            if fields and fields[0] in browser_names:
                if fields[0] in attributed:
                    raise ValueError('duplicate browser licence attribution')
                attributed.add(fields[0])
    for path, (component, licence) in LICENCES.items():
        version = versions[component]
        name = path.removeprefix(NOVNC) if path.startswith(NOVNC) else path.removeprefix(VENDOR)
        heading = f'  {component} {version} ({name})\nRecognized as: {licence}\n'.encode()
        text = public[path]
        block = rule + b'Applies to:\n' + heading + rule + text
        if not text.endswith(b'\n'):
            block += b'\n'
        _, found, tail = notices.partition(block)
        if not found or block in tail or (tail and not tail.startswith(b'\n' + rule)):
            raise ValueError('browser licence mismatch for ' + component)
    return {'source_url': link, 'rfb_sha256': hashes[RFB], 'browser_licences': len(LICENCES)}
