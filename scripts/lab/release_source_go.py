"""Cross-check format 4 Go package inventories against notices and source go.sum."""
import re

from release_source_manifest import BINARIES, _version
from release_source_notices import LICENCES, TOOLCHAIN, _document, _index, check_binary_source, check_purl

_BROWSER = {component for component, _ in LICENCES.values()}
_RULE = b'=' * 78 + b'\n'
_STDLIB = ('go', TOOLCHAIN)


def _sums(data):
    sums = {}
    for line in data.decode('ascii').splitlines():
        fields = line.split()
        if len(fields) != 3:
            raise ValueError('malformed Go checksum row')
        name, version, digest = fields
        if version.endswith('/go.mod'):
            continue
        key = name, version
        if key in sums or not re.fullmatch(r'h1:[a-zA-Z0-9+/]{43}=', digest):
            raise ValueError('invalid or ambiguous Go checksum')
        sums[key] = digest
    return sums


def _check_go_purl(package, name, version):
    module = 'stdlib' if name == 'go' else name.lower()
    escaped = version.replace('+', '%2B').replace('!', '%21')
    check_purl(package, f'pkg:golang/{module}@{escaped}')


def _linked(doc, binary, commit, sums):
    packages = _index(doc.get('packages'), 'name')
    root = packages.pop('bin/' + binary, {})
    check_binary_source(doc, root, commit)
    # The current producer uses the program's SHA-256 in the namespace.
    # Check the identifier locally. The reserved .invalid URL is never fetched.
    version = root.get('versionInfo')
    checksums = root.get('checksums')
    if not _version(version) or not isinstance(checksums, list) or len(checksums) != 1:
        raise ValueError('missing SPDX binary identity')
    checksum = checksums[0]
    digest = checksum.get('checksumValue') if isinstance(checksum, dict) else None
    if (not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest)
            or checksum.get('algorithm') != 'SHA256'
            or doc.get('name') != f'shapebox-{version}-linux-amd64-{binary}'
            or doc.get('documentNamespace') != f'https://spdx.invalid/shapebox/{version}/{binary}/{digest}'):
        raise ValueError('inconsistent SPDX document identity')
    edges = doc.get('relationships')
    if not isinstance(edges, list) or 'go' not in packages:
        raise ValueError('unexpected binary source or missing Go package')
    linked = {}
    for name, row in packages.items():
        if binary == 'control-plane' and name in _BROWSER:
            continue  # Checked separately against the browser provenance.
        version = row.get('versionInfo')
        if not isinstance(version, str):
            raise ValueError('missing Go version')
        key = name, version
        if name == 'go':
            if key != _STDLIB:
                raise ValueError('unexpected Go toolchain')
        elif key not in sums or row.get('sourceInfo') != (
                'Go module hash ' + sums[key] + ' (go.sum h1, verified against the module cache).'):
            raise ValueError('Go package differs from the release source')
        location = 'https://go.dev/dl/' if name == 'go' else 'NOASSERTION'
        if row.get('downloadLocation') != location:
            raise ValueError('unexpected Go download location')
        _check_go_purl(row, name, version)
        if row.get('licenseDeclared') != 'NOASSERTION' or row.get('licenseConcluded') != 'NOASSERTION':
            raise ValueError('unexpected Go licence assertion')
        linked[row['SPDXID']] = (key, row.get('comment'))
    remaining = set(linked)
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValueError('invalid SPDX relationship')
        if edge.get('relationshipType') != 'STATIC_LINK':
            continue
        target = edge.get('relatedSpdxElement')
        if (edge.get('spdxElementId') != root['SPDXID'] or not isinstance(target, str)
                or target not in remaining):
            raise ValueError('unexpected Go linkage')
        remaining.remove(target)
    if remaining:
        raise ValueError('missing Go linkage')
    return linked.values()


def check_go_notices(commit, files, go_sum, *, embedded=None):
    sums = _sums(go_sum)
    users = {}
    comments = {}
    for binary in BINARIES:
        doc = _document(files['sbom/' + binary + '.spdx.json'])
        linked = _linked(doc, binary, commit, sums)
        if embedded is not None:
            expected = {key: sums[key] for key, _ in linked if key != _STDLIB}
            if embedded.get(binary) != expected:
                raise ValueError('embedded Go modules differ from SPDX')
        for key, comment in linked:
            if comments.setdefault(key, comment) != comment:
                raise ValueError('inconsistent Go licence description')
            users.setdefault(key, []).append(binary)

    # Licence texts may be shared among packages. Collect each heading's
    # recognized label once per attributed component, ignoring NOTICE-only text.
    notices = files['THIRD_PARTY_NOTICES']
    groups = notices.split(_RULE + b'Applies to:\n')
    labels = {key: set() for key in users}
    attributed = set()
    for group in groups[1:]:
        heading, separator, body = group.partition(_RULE)
        if not separator or not body.strip():
            raise ValueError('incomplete notice group')
        rows = heading.decode('utf-8').splitlines()
        if not rows or not rows[-1].startswith('Recognized as: '):
            continue
        label = rows.pop().removeprefix('Recognized as: ')
        for row in rows:
            match = re.fullmatch(r'  (\S+) (\S+) \((.+)\)', row)
            if not match:
                raise ValueError('invalid notice attribution')
            name, version, _ = match.groups()
            if name in _BROWSER:
                continue
            if (name, version) not in labels or row in attributed:
                raise ValueError('unlisted or repeated Go notice attribution')
            attributed.add(row)
            labels[name, version].add(label)
    expected = set()
    for (name, version), binaries in users.items():
        licences = sorted(labels[name, version])
        if not licences or not all(re.fullmatch(r'[A-Za-z0-9.-]+', item) for item in licences):
            raise ValueError('missing recognized Go licence')
        recognized = ', '.join(licences)
        if comments[name, version] != f'License file(s) recognized by heuristic text match, not legal review: {recognized}.':
            raise ValueError('Go SPDX licence description differs from attribution')
        kind = 'go-stdlib' if name == 'go' else 'go-module'
        expected.add(f'{name} {version} [{kind}] license: {recognized}; used by: {", ".join(binaries)}'.encode())
    marker = _RULE + b'COMPONENTS\n' + _RULE
    if groups[0].count(marker) != 1:
        raise ValueError('missing Go inventory')
    for line in groups[0].partition(marker)[2].splitlines():
        if not line or b' [vendored-js] ' in line:
            continue
        if line not in expected:
            raise ValueError('Go notice inventory differs from SPDX')
        expected.remove(line)
    if expected:
        raise ValueError('missing Go notice inventory')
    return {'go_modules': len(users) - 1, 'binaries': len(BINARIES)}
