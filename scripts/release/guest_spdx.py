"""Render unsigned SPDX 2.3 inventories. Optionally compare local runtime files and offline disk pairs."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
import stat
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


# Both December 15 image inventories are pinned to this verifier set.
REBUILD_PAIRS = {
    'minimal': {'m': '384140157e471b9419275c94900600c88271100e8d492504b7d256967ebf018f',
                'n': '047de2904876497a645d6ddf701899e2a8e5b20c882fc6d6ec41dadd75f929e5'},
    'desktop': {'a': '44253c10a3cbab740593dc4559ce2e9995c3b06e7398567e8aa5e563a70e80f9',
                'b': 'c63c8d81fe802555276ed4e879e24af718a9a020e89baeae83f459b6dcf719b0'},
}
REBUILD_DOCUMENTS = {
    'minimal': 'a9bc0a58114f59d532e75fdabf55ec39666ad5079bbb897ec6dec856102b83ec',
    'desktop': '3c9cb1f32701d9bcc07381a61ec240f7aa9843221d03115e52b40cf77de7ab2b',
}


PAIRS_099CFEA86 = {
    'minimal': {'m': 'de460ad2554d3dcdd6e4d165b4c3a2e85e0887978156fd93f60f0152df965b21',
                'n': '78123f5d2910f859ece7be4216cfaba6ac39a174f8365fcc10084fed0b98cbde'},
    'desktop': {'a': '26160c58f17bf3051f033821c466aa41f1792d55f3626ed4d971e6eaa18bbeda',
                'b': '0edfeab0822add6e81419bb5522f67fb5c7ac9363dae48ef9f4ecdf60d2361c0'},
}
DOCUMENTS_099CFEA86 = {
    'minimal': 'c4152bca8c01c7a803d2d3505cb9d5ba7f5344758464e5de09eee3d91f53df16',
    'desktop': 'c3eef963385af97c404afe4b3666db47f4a3f368bd621112ec25e3580faac4a0',
}


def selection(rebuild):
    # Preserve the original boolean selectors for existing Python callers.
    if rebuild is False:
        return '5c2bfd537', '2026-12-14', PAIRS, IMAGE_DOCUMENTS
    if rebuild is True:
        return '4b4fd2469', '2026-12-15', REBUILD_PAIRS, REBUILD_DOCUMENTS
    require(rebuild == '099cfea86', 'unknown image build')
    return '099cfea86', '2026-12-16', PAIRS_099CFEA86, DOCUMENTS_099CFEA86


def companion(evidence, rebuild=False):
    packages = []

    def add(name, digest, source, **extra):
        packages.append(dict(SPDXID='SPDXRef-' + name, name=name, sourceInfo=source,
                             checksums=[dict(algorithm='SHA256', checksumValue=digest)],
                             filesAnalyzed=False, downloadLocation='NOASSERTION', copyrightText='NOASSERTION',
                             licenseDeclared='NOASSERTION', licenseConcluded='NOASSERTION', **extra))

    revision, day, records, _ = selection(rebuild)
    builds = evidence / ('desktop-rebuild-' + day)
    require(not builds.is_symlink() and not evidence.is_symlink(), 'invalid evidence directory')
    for template, pins in records.items():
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


# All retained builds use the same fixed image sizes. Read only the
# expected bytes plus one EOF check, even if a file grows during hashing.
DISK_BYTES = {'minimal': {'root.ext4': 2 << 30, 'data.ext4': 1 << 30},
              'desktop': {'root.ext4': 4 << 30, 'data.ext4': 1 << 30}}


def check_disk(fd, size, expected):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(fd, min(remaining, 1 << 20))
        require(chunk, 'truncated disk')
        digest.update(chunk)
        remaining -= len(chunk)
    require(not os.read(fd, 1), 'disk grew')
    require(digest.hexdigest() == expected, 'disk bytes differ')


def disk_identity(info):
    # Exclude access time, which the read itself can change.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


CANDIDATES_099CFEA86 = ('candidate-u9YLNuHQ', 'candidate-SDjdN59j',
                        'candidate-csNuiDcw', 'candidate-mk6JG2Yw')


@contextmanager
def pinned_disk_sets(*sets):
    """Hold all named inputs across every comparison and check them again before returning."""
    pins = []
    identities = set()
    groups = []
    with ExitStack() as stack:
        def pin(name, parent=None, size=None):
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            fd = os.open(name, flags | (os.O_DIRECTORY if size is None else 0), dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if size is not None:
                require(stat.S_ISREG(info.st_mode) and info.st_size == size, 'invalid disk file')
            identity = disk_identity(info)
            if len(sets) > 1:
                key = (info.st_dev, info.st_ino)
                require(key not in identities, 'reused disk or candidate directory')
                identities.add(key)
            require(disk_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == identity,
                    'disk set changed during open')
            pins.append((fd, name, parent, identity))
            return fd

        for minimal, desktop in sets:
            files = []
            for template, directory in [('minimal', minimal), ('desktop', desktop)]:
                directory_fd = pin(directory)
                for filename, size in DISK_BYTES[template].items():
                    name = 'linux-' + template + '-' + filename
                    files.append((pin(filename, directory_fd, size), size, name))
            groups.append(files)

        yield groups
        # A previous disk or its containing directory may have been replaced
        # while another disk was read. Check children before their parents.
        for fd, name, parent, identity in reversed(pins):
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(disk_identity(named) == identity and disk_identity(os.fstat(fd)) == identity,
                    'disk set changed during comparison')


def checked_runtime(evidence, runtime_dir, agent, rebuild=False, disks=None):
    if disks is None:
        return runtime_document(evidence, runtime_dir, agent, rebuild, None)
    with pinned_disk_sets(disks) as (files,):
        return runtime_document(evidence, runtime_dir, agent, rebuild, files)


def checked_both_sets(evidence, runtime_dir, agent, directories):
    require(tuple(path.name for path in directories) == CANDIDATES_099CFEA86,
            'unexpected candidate names or order')
    with pinned_disk_sets(directories[:2], directories[2:]) as (first, second):
        left = runtime_document(evidence, runtime_dir, agent, '099cfea86', first)
        right = runtime_document(evidence, runtime_dir, agent, '099cfea86', second)
        require(left == right, 'runtime inventories differ')
    return left


def runtime_document(evidence, runtime_dir, agent, rebuild, files):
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
    revision, day, _, documents = selection(rebuild)
    suffix = f'-{revision}-{day}.spdx.json'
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
    require(agents['minimal'] == embedded, 'inconsistent guest agent metadata')
    embedded['sourceInfo'] = ('Local file SHA256 matched minimal and desktop inventories: ' +
                              ', '.join(documents.values()))
    packages.append(embedded)
    comment = 'Unsigned local SHA256 comparison only. No disk bytes, signatures or installation verified.'
    if files is not None:
        for fd, size, name in files:
            item = retained[name]
            check_disk(fd, size, item['checksums'][0]['checksumValue'])
            item['sourceInfo'] += '. Local file SHA256 matched.'
            packages.append(item)
        comment = 'Unsigned local SHA256 comparison of runtime and both disk pairs. No signatures or installation verified.'
    namespace = sha(json.dumps(packages, sort_keys=True, separators=(',', ':')).encode())
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='shapebox-checked-linux-amd64-runtime',
                documentNamespace='https://spdx.org/spdxdocs/shapebox-runtime-' + namespace,
                creationInfo=dict(created='1970-01-01T00:00:00Z', creators=['Tool: guest_spdx.py']),
                comment=comment,
                documentDescribes=[p['SPDXID'] for p in packages], packages=packages)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--companion', type=Path, required=True, metavar='EVIDENCE_DIRECTORY')
    parser.add_argument('--check-runtime', nargs=2, type=Path, metavar=('RUNTIME_DIRECTORY', 'GUEST_AGENT'),
                        help='verify vmlinux, firecracker, jailer and the guest agent')
    disks = parser.add_mutually_exclusive_group()
    disks.add_argument('--check-disks', nargs=2, type=Path, metavar=('MINIMAL_DIRECTORY', 'DESKTOP_DIRECTORY'),
                       help='also read root.ext4 and data.ext4 in each directory with --check-runtime')
    disks.add_argument('--check-both-sets', nargs=4, type=Path,
                       metavar=('MINIMAL_M', 'DESKTOP_A', 'MINIMAL_N', 'DESKTOP_B'),
                       help='verify both sets of distinct 16 December candidates together')
    builds = parser.add_mutually_exclusive_group()
    builds.add_argument('--rebuild-4b4fd2469', dest='rebuild', action='store_true',
                        help='use the 15 December disk pairs and both guest inventories')
    builds.add_argument('--rebuild-099cfea86', dest='rebuild', action='store_const', const='099cfea86',
                        help='use the 16 December disk pairs and both guest inventories')
    args = parser.parse_args(argv)
    if args.check_disks and not args.check_runtime:
        parser.error('--check-disks requires --check-runtime')
    if args.check_both_sets and (not args.check_runtime or args.rebuild != '099cfea86'):
        parser.error('--check-both-sets requires --check-runtime and --rebuild-099cfea86')
    try:
        if args.check_both_sets:
            result = checked_both_sets(args.companion, *args.check_runtime, args.check_both_sets)
        elif args.check_runtime:
            result = checked_runtime(args.companion, *args.check_runtime, rebuild=args.rebuild, disks=args.check_disks)
        else:
            result = companion(args.companion, args.rebuild)
    except (OSError, ValueError, KeyError, TypeError):
        parser.error('unreadable or inconsistent artifact records')
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
