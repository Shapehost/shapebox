"""Render unsigned SPDX 2.3 inventories. Optionally compare four local runtime files."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_inventory import SNAPSHOT, checksums, decode, read, require, sha


def document(template, inputs, installed, namespace):
    root = 'SPDXRef-' + template.capitalize()
    packages, relationships = [], []

    def package(ref, name, source, digest=None, **extra):
        if digest:
            extra['checksums'] = [dict(algorithm='SHA256', checksumValue=digest)]
        packages.append(dict(SPDXID=ref, name=name, sourceInfo=source, downloadLocation='NOASSERTION',
                             filesAnalyzed=False, licenseConcluded='NOASSERTION', licenseDeclared='NOASSERTION',
                             copyrightText='NOASSERTION', **extra))
        if ref != root:
            relationships.append(dict(spdxElementId=root, relationshipType='CONTAINS', relatedSpdxElement=ref))

    package(root, 'linux-' + template + '-root.ext4', 'Ubuntu Base 24.04.5 amd64, snapshot ' + SNAPSHOT,
            inputs['root.ext4'], primaryPackagePurpose='OPERATING_SYSTEM',
            comment='Unsigned build records only. No disk or archive bytes verified. Package table SHA256 ' +
                    inputs['packages.tsv'] + '. Requested pins SHA256 ' + inputs['requested-package-pins.txt'])
    for name in ('guest-agent', 'busybox'):
        package('SPDXRef-' + name, name, 'Recorded builder input', inputs[name])
    if template == 'desktop':
        package('SPDXRef-Firefox', 'Mozilla Firefox', 'Version output and source archive SHA256 ' +
                inputs['firefox.tar.xz'], versionInfo='160.0')
    for index, (name, row) in enumerate(sorted(installed.items())):
        origin = 'dpkg-query, architecture ' + row['architecture']
        if row['requested']:
            origin += ', explicit builder pin'
        if 'archive_sha256' in row:
            origin += ', recorded source archive SHA256 ' + row['archive_sha256']
        package('SPDXRef-deb-' + str(index), name, origin, versionInfo=row['version'])
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='shapebox-' + template + '-guest-amd64',
                documentNamespace='https://spdx.org/spdxdocs/shapebox-' + template + '-' + namespace,
                creationInfo=dict(created='1970-01-01T00:00:00Z',
                                  creators=['Tool: ' + template + '_guest_inventory.py']),
                documentDescribes=[root], packages=packages, relationships=relationships)


# Fixed inputs for the companion to the 5c2bfd537 image documents. These
# records identify artifacts, not a deployment of those images on that VMM.
PAIRS = {
    'minimal': {'m': 'cba6a0c73bb4faff950eaccf2cb2bf99e32644d65bbd0f36325d0757b8c6f4da',
                'n': '06e5e4ef8ba345fc45d8603cc092bf459612c4c333baecc2ecb26dd2415c406f'},
    'desktop': {'a': 'fd31420c59d2b69c003e2515ed506d29d9ed27c814a8cb1e81b92330fd4f6e95',
                'b': '2634abcfbd6a9638e2fda5ffce85d78b84cb7dae4dc87663f6a6c88099956660'},
}
HISTORICAL = '5d345712338a60d8dddd45aa1b7f76393b9bcb0018643371302eda7aa22a5e56'


IMAGE_DOCUMENTS = {
    'minimal': '1e10a6b3eee8ee6b519c08c257a47ebd44a3c22ba62d5df24e374c6b4a9c5ce7',
    'desktop': 'e6244aa2a8da8479dd7b12300f1b26d5df0514c396e77ff7cec203ce0cb44837',
}


# The new minimal verifier records bind the disk hashes, but do not
# include a digest for the package table or embedded guest agent.
REBUILD_PAIRS = {
    'minimal': {'m': '384140157e471b9419275c94900600c88271100e8d492504b7d256967ebf018f',
                'n': '047de2904876497a645d6ddf701899e2a8e5b20c882fc6d6ec41dadd75f929e5'},
    'desktop': {'a': '44253c10a3cbab740593dc4559ce2e9995c3b06e7398567e8aa5e563a70e80f9',
                'b': 'c63c8d81fe802555276ed4e879e24af718a9a020e89baeae83f459b6dcf719b0'},
}
REBUILD_DESKTOP = '3c9cb1f32701d9bcc07381a61ec240f7aa9843221d03115e52b40cf77de7ab2b'


def companion(evidence, rebuild=False):
    packages = []

    def add(name, digest, source, **extra):
        packages.append(dict(SPDXID='SPDXRef-' + name, name=name, sourceInfo=source,
                             checksums=[dict(algorithm='SHA256', checksumValue=digest)],
                             filesAnalyzed=False, downloadLocation='NOASSERTION', copyrightText='NOASSERTION',
                             licenseDeclared='NOASSERTION', licenseConcluded='NOASSERTION', **extra))

    builds = evidence / ('desktop-rebuild-2026-12-15' if rebuild else 'desktop-rebuild-2026-12-14')
    revision = '4b4fd2469' if rebuild else '5c2bfd537'
    require(not builds.is_symlink() and not evidence.is_symlink(), 'invalid evidence directory')
    for template, pins in (REBUILD_PAIRS if rebuild else PAIRS).items():
        pairs = set()
        for label, digest in pins.items():
            raw = read(builds / ('check-' + label + '.txt'), 8192)
            require(sha(raw) == digest, 'unexpected verifier record')
            # Each pinned verifier ends with five hashes, profile and CANDIDATE_OK.
            hashes = checksums(b''.join(raw.splitlines(keepends=True)[-7:-2]))
            pairs.add((hashes['root.ext4'], hashes['data.ext4']))
        require(len(pairs) == 1, 'different disk pairs')
        root, data = pairs.pop()
        source = revision + ' rebuild, paired verifier SHA256: ' + ', '.join(pins.values())
        add('linux-' + template + '-root.ext4', root, source)
        add('linux-' + template + '-data.ext4', data, source)

    raw = read(evidence / 'rel12-guest-inventory-2026-12-14.json')
    require(sha(raw) == HISTORICAL, 'unexpected historical runtime record')
    runtime = decode(raw)['runtime']
    for name in ('kernel', 'firecracker', 'jailer'):
        add(name, runtime[name]['sha256'], 'Separate November Linux smoke record SHA256: ' + HISTORICAL,
            versionInfo=runtime[name]['version'])

    namespace = sha(json.dumps(packages, sort_keys=True, separators=(',', ':')).encode())
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='shapebox-retained-linux-amd64-artifacts',
                documentNamespace='https://spdx.org/spdxdocs/shapebox-retained-' + namespace,
                creationInfo=dict(created='1970-01-01T00:00:00Z', creators=['Tool: guest_spdx.py']),
                comment='Unsigned records only. No artifact bytes verified or joint installation established.',
                documentDescribes=[p['SPDXID'] for p in packages], packages=packages)


def checked_runtime(evidence, runtime_dir, agent, rebuild=False):
    """Emit only the packages whose bytes were read. Never infer a disk match."""
    require(not runtime_dir.is_symlink(), 'invalid runtime directory')
    retained = {p['name']: p for p in companion(evidence, rebuild)['packages']}
    packages = []
    for name in ('kernel', 'firecracker', 'jailer'):
        item = retained[name]
        path = runtime_dir / ('vmlinux' if name == 'kernel' else name)
        require(sha(read(path, 64 << 20)) == item['checksums'][0]['checksumValue'],
                'runtime bytes differ')
        item['sourceInfo'] += '. Local file SHA256 matched.'
        packages.append(item)

    agent_hash = sha(read(agent, 32 << 20))
    agents = {}
    documents = {'desktop': REBUILD_DESKTOP} if rebuild else IMAGE_DOCUMENTS
    suffix = '-4b4fd2469-2026-12-15.spdx.json' if rebuild else '-5c2bfd537-2026-12-14.spdx.json'
    for template, pin in documents.items():
        raw = read(evidence / ('rel12-' + template + suffix))
        require(sha(raw) == pin, 'unexpected image inventory')
        doc = decode(raw)
        name = 'linux-' + template + '-root.ext4'
        root, = [p for p in doc['packages'] if p['name'] == name]
        embedded, = [p for p in doc['packages'] if p['SPDXID'] == 'SPDXRef-guest-agent']
        require(root['checksums'] == retained[name]['checksums'] and
                embedded['checksums'] == [dict(algorithm='SHA256', checksumValue=agent_hash)],
                'inconsistent image or guest agent')
        agents[template] = embedded
    embedded = agents['desktop']
    if rebuild:
        embedded['sourceInfo'] = 'Local file SHA256 matched desktop inventory only: ' + REBUILD_DESKTOP
    else:
        require(agents['minimal'] == embedded, 'inconsistent guest agent metadata')
        embedded['sourceInfo'] = ('Local file SHA256 matched minimal and desktop inventories: ' +
                                  ', '.join(IMAGE_DOCUMENTS.values()))
    packages.append(embedded)
    namespace = sha(json.dumps(packages, sort_keys=True, separators=(',', ':')).encode())
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='shapebox-checked-linux-amd64-runtime',
                documentNamespace='https://spdx.org/spdxdocs/shapebox-runtime-' + namespace,
                creationInfo=dict(created='1970-01-01T00:00:00Z', creators=['Tool: guest_spdx.py']),
                comment='Unsigned local SHA256 comparison only. No disk bytes, signatures or installation verified.',
                documentDescribes=[p['SPDXID'] for p in packages], packages=packages)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion', type=Path, required=True, metavar='EVIDENCE_DIRECTORY')
    parser.add_argument('--check-runtime', nargs=2, type=Path, metavar=('RUNTIME_DIRECTORY', 'GUEST_AGENT'),
                        help='read vmlinux, firecracker, jailer and the guest agent, and emit only these four packages')
    parser.add_argument('--rebuild-4b4fd2469', dest='rebuild', action='store_true',
                        help='use the 15 December disk pairs and desktop-only guest agent evidence')
    args = parser.parse_args()
    try:
        result = (checked_runtime(args.companion, *args.check_runtime, rebuild=args.rebuild)
                  if args.check_runtime else companion(args.companion, args.rebuild))
    except (OSError, ValueError, KeyError, TypeError):
        parser.error('unreadable or inconsistent artifact records')
    print(json.dumps(result, sort_keys=True, indent=2))
