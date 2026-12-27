"""Offline cross-check of reviewed browser sources and format 4 archive entries.

The caller authenticates the manifest and archive, compares public files with
Git at the manifest commit and checks LICENSE and NOTICE against the manifest.
"""
import hashlib
import json
import re

from release_source_manifest import _version

MODULE = 'github.com/shapehost/shapebox'
TOOLCHAIN = 'go1.27.3'
REPOSITORY = 'https://github.com/Shapehost/shapebox'
VENDOR = 'internal/httpapi/vendor/'
NOVNC = VENDOR + 'novnc/'
RFB = NOVNC + 'core/rfb.js'
PROVENANCE = NOVNC + 'provenance.json'
# Review the patch set again when changing the upstream noVNC release.
NOVNC_VERSION = '1.7.0'
NOVNC_ARCHIVE = f'https://api.github.com/repos/novnc/noVNC/tarball/v{NOVNC_VERSION}'
NOVNC_SOURCE = f'https://github.com/novnc/noVNC/releases/tag/v{NOVNC_VERSION}'
UPSTREAM = 'c46dfefbf869eda0c6d06c5dd86c42e96fc8a77c125e91599a2cdf3841261564'
LICENCES = {
    NOVNC + 'LICENSE.txt': ('noVNC', 'MPL-2.0'),
    NOVNC + 'vendor/pako/LICENSE': ('pako', 'MIT'),
    VENDOR + 'xterm-LICENSE': ('@xterm/xterm', 'MIT'),
    VENDOR + 'addon-fit-LICENSE': ('@xterm/addon-fit', 'MIT'),
}
BROWSER_PACKAGES = frozenset(component for component, _ in LICENCES.values())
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
    if (provenance.get('project') != 'noVNC' or provenance.get('version') != NOVNC_VERSION
            or not isinstance(patches, list) or len(patches) != 1
            or not isinstance(patches[0], dict) or patches[0].get('file') != 'core/rfb.js'):
        raise ValueError('review changed noVNC patch scope')
    patch = patches[0]
    archive = provenance.get('archive_sha256')
    description = patch.get('description')
    if not isinstance(archive, str) or not re.fullmatch('[0-9a-f]{64}', archive):
        raise ValueError('invalid noVNC archive digest')
    if not isinstance(description, str) or not description.strip():
        raise ValueError('missing noVNC patch description')
    if provenance.get('archive_url') != NOVNC_ARCHIVE:
        raise ValueError('unexpected noVNC archive URL')
    if provenance.get('source') != NOVNC_SOURCE:
        raise ValueError('unexpected noVNC release source')
    if (patch.get('upstream_sha256') != UPSTREAM or hashes[RFB] == UPSTREAM
            or patch.get('patched_sha256') != hashes[RFB]):
        raise ValueError('noVNC patch digest mismatch')
    files = provenance.get('files')
    for path, digest in hashes.items():
        if path.startswith(NOVNC) and (
                not isinstance(files, dict) or files.get(path[len(NOVNC):]) != digest):
            raise ValueError('noVNC provenance file digest mismatch')
    for name, digest in files.items():
        if (any(part in ('', '.', '..') for part in name.split('/'))
                or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
            raise ValueError('invalid noVNC provenance file')
        hashes[NOVNC + name] = digest
    # Compare the producer's archive and patch claims against reviewed Git
    # metadata. This comparison never downloads the upstream archive.
    return f'Upstream release archive SHA-256 {archive}. Local patch to core/rfb.js: {description}'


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
    versions = {'pako': match[1], 'noVNC': NOVNC_VERSION}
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


def _check_browser_inventory(notices, versions, release, commit, link):
    rule = b'=' * 78 + b'\n'
    marker = rule + b'COMPONENTS\n' + rule
    if notices.count(marker) != 1:
        raise ValueError('missing or ambiguous component inventory')
    preamble, _, body = notices.partition(marker)
    if any(line.lstrip().startswith(b'THIRD-PARTY NOTICES') for line in preamble.splitlines()[1:]):
        raise ValueError('ambiguous THIRD_PARTY_NOTICES release heading')
    expected_header = f"""THIRD-PARTY NOTICES for shapebox {release} (source commit {commit})

This archive's binaries link the Go standard library and the third-party Go
modules below, and the control-plane embeds the vendored browser libraries
below. The component list is derived from the Go build info embedded in each
shipped binary and from the vendored-library provenance files; license files
are copied verbatim from the verified module cache, the Go toolchain and the
vendored sources. License identifiers are heuristic text matches, not legal
conclusions. The sbom/*.spdx.json files carry the same inventory per binary.
The shapebox project itself is licensed under Apache-2.0: see LICENSE and NOTICE
at the root of this archive.

Source for the locally modified noVNC core/rfb.js (MPL-2.0) in this release
{link}

""".encode()
    if preamble != expected_header:
        raise ValueError('unexpected project licence or source disclosure in THIRD_PARTY_NOTICES')
    inventory = body.partition(rule)[0]
    expected = {
        f'{name} {versions[name]} [vendored-js] license: {licence}; used by: control-plane'.encode()
        for name, licence in LICENCES.values()
    }
    names = {name.encode() for name in versions}
    for line in inventory.splitlines():
        fields = line.split(None, 1)
        if b'[vendored-js]' in line or (fields and fields[0] in names):
            if line not in expected:
                raise ValueError('unexpected browser component attribution')
            expected.remove(line)
    if expected:
        raise ValueError('missing browser component attribution')


def check_purl(package, locator):
    expected = {'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl',
                'referenceLocator': locator}
    if package.get('externalRefs') != [expected]:
        raise ValueError('unexpected SPDX package purl')


def _check_browser_source(package, name, version):
    source = 'github/novnc/novnc' if name == 'noVNC' else 'npm/' + name.replace('@', '%40')
    check_purl(package, f'pkg:{source}@{version}')
    if name == 'noVNC':
        location = NOVNC_SOURCE
    elif name == 'pako':
        location = 'https://github.com/nodeca/pako'
    else:
        location = f'https://www.npmjs.com/package/{name}/v/{version}'
    if package.get('downloadLocation') != location:
        raise ValueError('unexpected browser SPDX download location')


def _check_browser_ownership(doc, packages, files, hashes, versions):
    # The format 4 builder emits one CONTAINS edge per browser package
    # and per file. A correct digest alone cannot identify the owner.
    if set(files) != {'./' + path for path in hashes}:
        raise ValueError('unexpected control-plane SPDX file inventory')
    root = packages['bin/control-plane']['SPDXID']
    expected = set()
    for name in versions:
        package = packages[name]
        _check_browser_source(package, name, versions[name])
        declared = 'MPL-2.0' if name == 'noVNC' else 'NOASSERTION'
        if package.get('licenseDeclared') != declared or package.get('licenseConcluded') != 'NOASSERTION':
            raise ValueError('unexpected browser SPDX licence')
        expected.add((root, package['SPDXID']))
    for path in hashes:
        if path.startswith(NOVNC):
            owner = 'pako' if path.startswith(NOVNC + 'vendor/pako/') else 'noVNC'
        else:
            owner = XTERM_FILES[path.removeprefix(VENDOR)]
        expected.add((packages[owner]['SPDXID'], files['./' + path]['SPDXID']))
    relationships = doc.get('relationships')
    if not isinstance(relationships, list):
        raise ValueError('missing SPDX relationships')
    for row in relationships:
        if not isinstance(row, dict) or row.get('relationshipType') == 'CONTAINED_BY':
            raise ValueError('unexpected SPDX relationship')
        if row.get('relationshipType') != 'CONTAINS':
            continue
        edge = row.get('spdxElementId'), row.get('relatedSpdxElement')
        if not all(isinstance(value, str) for value in edge) or edge not in expected:
            raise ValueError('unexpected browser SPDX ownership')
        expected.remove(edge)
    if expected:
        raise ValueError('missing browser SPDX ownership')


def _check_subject(doc, binary):
    # Package, file and snippet identifiers share the document namespace.
    elements = [doc]
    for field in ('packages', 'files', 'snippets'):
        rows = doc.get(field, [])
        if not isinstance(rows, list):
            raise ValueError('invalid SPDX element list')
        elements.extend(rows)
    ids = _index(elements, 'SPDXID')
    if [p['name'] for p in doc['packages'] if p['name'].startswith('bin/')] != [binary['name']]:
        raise ValueError('conflicting SPDX binary package')
    document = doc['SPDXID']
    subject = binary['SPDXID']
    edges = doc.get('relationships')
    if document != 'SPDXRef-DOCUMENT' or not isinstance(edges, list):
        raise ValueError('invalid SPDX document or relationships')
    # Match the current producer's graph. The browser comparison below
    # additionally checks each contained file against its exact owner.
    browser = {p['SPDXID'] for p in doc['packages']
               if binary['name'] == 'bin/control-plane' and p['name'] in BROWSER_PACKAGES}
    linked = {p['SPDXID'] for p in doc['packages']} - browser - {subject}
    files = {f['SPDXID'] for f in doc.get('files', [])}
    described = []
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValueError('invalid SPDX relationship')
        relation = edge.get('relationshipType')
        source = edge.get('spdxElementId')
        target = edge.get('relatedSpdxElement')
        if not all(isinstance(value, str) and value in ids for value in (source, target)):
            raise ValueError('unknown SPDX relationship endpoint')
        if relation == 'DESCRIBES' and source == document:
            described.append(target)
        elif relation == 'DESCRIBED_BY' and source == subject and target == document:
            continue
        elif relation == 'STATIC_LINK' and source == subject and target in linked:
            linked.remove(target)
        elif relation == 'CONTAINS' and ((source == subject and target in browser)
                                        or (source in browser and target in files)):
            continue
        else:
            raise ValueError('unexpected SPDX relationship')
    if described != [subject] or doc.get('documentDescribes', described) != described:
        raise ValueError('missing or conflicting SPDX binary subject')
    if linked:
        raise ValueError('missing Go linkage')


def check_binary_source(doc, binary, commit):
    # The current producer records its revision twice. A substring match
    # would allow a second, conflicting revision in the same statement.
    creation = doc.get('creationInfo')
    expected = (f'Go main module {MODULE} built from source commit {commit} '
                f'with {TOOLCHAIN} (CGO disabled, trimpath).')
    comment = ('Generated from the Go build info embedded in the binary and from vendored-library '
               f'provenance files in the clean source checkout at {commit}. '
               'The timestamp is a fixed epoch for reproducibility, not the build time. '
               'Licenses are not legal conclusions.')
    if (doc.get('spdxVersion') != 'SPDX-2.3' or binary.get('sourceInfo') != expected
            or not isinstance(creation, dict) or creation.get('comment') != comment):
        raise ValueError('SPDX source mismatch')
    if (doc.get('dataLicense') != 'CC0-1.0' or creation.get('created') != '1970-01-01T00:00:00Z'
            or creation.get('creators') != ['Tool: shapebox-release-build']):
        raise ValueError('unexpected SPDX producer metadata')
    _check_subject(doc, binary)
    # Go modules, the standard library and vendored packages all use
    # the same declarations, even when individual files are inventoried.
    for package in doc['packages']:
        if package['SPDXID'] == binary['SPDXID']:
            continue
        if package['name'] in BROWSER_PACKAGES | {'go'} and 'sourceInfo' in package:
            raise ValueError('unexpected SPDX dependency source statement')
        if ('checksums' in package or package.get('filesAnalyzed') is not False
                or package.get('copyrightText') != 'NOASSERTION'):
            raise ValueError('unexpected SPDX dependency metadata')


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
    if references != [link.encode()]:
        raise ValueError('expected one exact source commit link in THIRD_PARTY_NOTICES')

    hashes = {path: hashlib.sha256(public[path]).hexdigest() for path in (RFB, *LICENCES, PAKO_README)}
    novnc_comment = _check_patch(public, hashes)
    doc = _document(spdx)
    packages = _index(doc.get('packages'), 'name')
    binary = packages.get('bin/control-plane', {})
    check_binary_source(doc, binary, commit)
    release = binary.get('versionInfo')
    if (not _version(release)
            or lines[0] != f'THIRD-PARTY NOTICES for shapebox {release} (source commit {commit})'.encode()):
        raise ValueError('unexpected THIRD_PARTY_NOTICES release heading')
    versions = _source_versions(public, hashes)
    for component, version in versions.items():
        if packages.get(component, {}).get('versionInfo') != version:
            raise ValueError('control-plane SPDX release mismatch for ' + component)
    # Compare each heuristic licence label with the same reviewed inventory
    # used for the notice rows, including the producer's provenance notes.
    for name, licence in LICENCES.values():
        comment = f'License file(s) recognized by heuristic text match, not legal review: {licence}.'
        if name == 'noVNC':
            comment += ' ' + novnc_comment
        elif name == 'pako':
            comment += ' ES6-module translation bundled inside noVNC at vendor/pako.'
        if packages[name].get('comment') != comment:
            raise ValueError(f'unexpected {name} SPDX comment')
    _check_browser_inventory(notices, versions, release, commit, link)
    files = _index(doc.get('files'), 'fileName')
    _check_browser_ownership(doc, packages, files, hashes, versions)
    for path, digest in hashes.items():
        entry = files['./' + path]
        if entry.get('checksums') != [{'algorithm': 'SHA256', 'checksumValue': digest}]:
            raise ValueError('control-plane SPDX digest mismatch for ' + path)
        if ('sourceInfo' in entry or entry.get('licenseConcluded') != 'NOASSERTION'
                or entry.get('copyrightText') != 'NOASSERTION'):
            raise ValueError('unexpected control-plane SPDX file declaration for ' + path)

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
