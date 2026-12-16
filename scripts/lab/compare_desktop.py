#!/usr/bin/env python3
"""Read two offline desktop evidence directories. No build, execution or promotion."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

MIB = 1 << 20
HEX = r'[0-9a-f]{64}'
SNAPSHOT = '20261111T000000Z'
APT_PREFIX = f'apt-metadata/snapshot.ubuntu.com_ubuntu_{SNAPSHOT}_dists_'
SNAPSHOT_PINS_SHA = '88e93f6a32f112a8af99ca1d570f55a9d57296256bb712c1602541b087989a2e'
SUITES = ('noble', 'noble-security', 'noble-updates')
SNAPSHOT_FILES = {
    APT_PREFIX + suite + '_' + local: suite + '.' + upstream
    for suite in SUITES
    for local, upstream in (('InRelease', 'InRelease'),
                            ('main_binary-amd64_Packages', 'main.Packages'),
                            ('universe_binary-amd64_Packages', 'universe.Packages'))
}
HELLO_VERSION = '2.10-3build1'
VNC_OPTIONS = ('SecurityTypes', 'AlwaysShared', 'AcceptCutText', 'SendCutText', 'rfbport')
IMAGES = {'root.ext4': 4096 * MIB, 'data.ext4': 1024 * MIB}
REPORTS = {name + '.normalization.json' for name in IMAGES}
FORMATTER = set('mke2fs-version.txt mke2fs-ldd.txt mke2fs-libraries.json '
                'mke2fs-libraries.sha256 mke2fs-host-packages.tsv'.split())
LOCAL = FORMATTER | {'build-script.sh', 'normalize-linux-ext4.py', 'guest-agent', 'busybox', 'mke2fs.conf'}
INPUTS = (LOCAL - {'mke2fs.conf'}) | REPORTS | set(
    'firefox-KEY firefox-SHA512SUMS firefox-SHA512SUMS.asc firefox-signature-status.txt '
    'firefox-version.txt tigervnc-help.txt packages.tsv requested-package-pins.txt build-inputs.sha256'.split())
SUMS = INPUTS | IMAGES.keys() | set(
    'firefox.tar.xz firefox-unprivileged-version.txt base.tar.gz ubuntu-SHA256SUMS '
    'ubuntu-SHA256SUMS.gpg apt-inputs.sha256'.split())
KEYRINGS = {f'/usr/share/keyrings/ubuntu-{key}-keyring.gpg' for key in ('archive', 'cloudimage', 'cdimage')}
CA = '/etc/ssl/certs/ca-certificates.crt'
MK = '/usr/sbin/mke2fs'
PINS = {
    'build-script.sh': 'ddb49fc234aeac7197e0e65f45eaef7ff04a8b4cd9760a71b56af5c7ec6b9b78',
    'normalize-linux-ext4.py': 'a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1',
    'busybox': 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14',
    'mke2fs.conf': 'def9e1d4dbf51f44c51303349338086cf23d60c3cc7e9e99442ee554eb9f5de6',
    MK: '07cd24ce58a410cc9cee93c55ae5ac95986df016c5907dc7a49b55389bd41ed2',
    'base.tar.gz': 'e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86',
    'firefox-KEY': 'b0c538f0f145fa902ac55455d92d4e9a627c2c6865d79c81b280bcb55d75b798',
    'firefox-SHA512SUMS': '8ed08e26b7925dac723701b458ac8dab2983711f6104828a8fbd22be543445bf',
}
FIREFOX = ('e9c7ed0d4abc6eb3648c2c5652bd325e690423ef49414ef201eac59c0932ea8e'
           'c52260cf652510b2c98971c7e7eb36e6be8101d87cae17c6dd28ed763bac32a6')
TOOLS = {
    'debugfs': '1e83118cc9582afcad2711fbb7f40f56668adccb386d988cb6d9ad5c2d001049',
    'e2fsck': 'c69c6315f602d389821b3a1dab1308618616259400f2cf5d997243c4a83c284c',
}
MANIFEST = {
    'version': 1, 'source_date_epoch': 1794355200, 'template': 'linux-desktop',
    'base_url': 'https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz',
    'snapshot_url': 'https://snapshot.ubuntu.com/ubuntu/' + SNAPSHOT,
    'desktop_policy': 'rfb3.8-raw-v1', 'firefox_version': '160.0',
    'qualified': False, 'reproducibility_verified': False,
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(rows):
    result = {}
    for key, value in rows:
        require(key not in result, f'duplicate key {key!r}')
        result[key] = value
    return result


def read(path, limit=MIB):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
            f'unsafe or oversized file {path}')
    return path.read_bytes().decode('utf-8')


def sums(path):
    rows = read(path, 8 * MIB).split('\n')
    require(rows.pop() == '' and rows, f'incomplete {path}')
    for row in rows:
        require(re.fullmatch(HEX + r'  [!-~]+', row), f'invalid row in {path}')
    return unique((row[66:], row[:64]) for row in rows)


def verify(path, expected):
    info = path.lstat()
    name = path.name
    limit = IMAGES.get(name, {'base.tar.gz': 512 * MIB, 'firefox.tar.xz': 256 * MIB,
                              'guest-agent': 64 * MIB}.get(name, 512 * MIB))
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
            f'unsafe or oversized file {path}')
    if name in IMAGES:
        require(info.st_size == limit, f'wrong image length {path}')
    if name == 'guest-agent':
        require(info.st_size > 0, 'empty guest-agent')
    sha = hashlib.sha256()
    firefox = hashlib.sha512() if name == 'firefox.tar.xz' else None
    with path.open('rb') as stream:
        while chunk := stream.read(MIB):
            sha.update(chunk)
            if firefox:
                firefox.update(chunk)
    require(sha.hexdigest() == expected, f'checksum mismatch {path}')
    if firefox:
        require(firefox.hexdigest() == FIREFOX, 'Firefox pin mismatch')


def apt_files(root):
    # Enumerate independently. Never open a path taken from a checksum row.
    files = set()
    for directory in ('apt-metadata', 'package-archives'):
        pending = [root / directory]
        while pending:
            folder = pending.pop()
            require(stat.S_ISDIR(folder.lstat().st_mode), f'unsafe directory {folder}')
            for child in folder.iterdir():
                if stat.S_ISDIR(child.lstat().st_mode):
                    pending.append(child)
                else:
                    files.add(str(child.relative_to(root)))
    suites = {APT_PREFIX + suite + '_InRelease' for suite in SUITES}
    require(SNAPSHOT_FILES.keys() <= files, 'missing snapshot metadata')
    require({p for p in files if p.endswith('_InRelease')} == suites, 'snapshot suite mismatch')
    require(any(p.startswith('package-archives/') and p.endswith('.deb') for p in files), 'missing archives')
    return files


def snapshot_pins():
    # The reviewed metadata belongs to the verifier, never to either candidate.
    raw = read(Path(__file__).with_name('linux_snapshot_pins.json'))
    require(hashlib.sha256(raw.encode()).hexdigest() == SNAPSHOT_PINS_SHA, 'snapshot pin file mismatch')
    pins = json.loads(raw, object_pairs_hook=unique)
    require(pins['snapshot'] == SNAPSHOT and pins['files'].keys() == set(SNAPSHOT_FILES.values()),
            'snapshot metadata set mismatch')
    return pins['files']


def packages(root):
    # The script copy was hashed against the reviewed builder before this read.
    match = re.search(r'^packages=\(([^()\n]+)\)$', read(root / 'build-script.sh'), re.M)
    require(match, 'missing package declarations')
    pins = {}
    for line in read(root / 'requested-package-pins.txt').splitlines():
        name, sep, version = line.partition('=')
        require(sep and version and name not in pins, 'invalid requested package pin')
        pins[name] = version
    require(list(pins) == match[1].split(), 'requested package set mismatch')
    installed = set()
    seen = set()
    for line in read(root / 'packages.tsv', 8 * MIB).splitlines():
        fields = line.split('\t')
        require(len(fields) == 4, 'invalid packages.tsv')
        name, version, arch, status = fields
        require((name, arch) not in seen, f'duplicate package record {name}:{arch}')
        seen.add((name, arch))
        require(name != 'hello' or status[1:2] != 'i', 'workflow package hello already installed')
        if status == 'ii ' and arch in ('amd64', 'all'):
            installed.add((name, version))
    require(pins.items() <= installed, 'requested package version missing from installed packages')


def workflow_inputs(root):
    # Read the already verified retained index, respecting Debian stanza boundaries.
    # Streaming avoids loading every package description into memory.
    index = root / (APT_PREFIX + 'noble_main_binary-amd64_Packages')
    found = False
    fields = {}
    with index.open('rb') as stream:
        while True:
            line = stream.readline(MIB + 1)
            require(len(line) <= MIB, 'oversized package index line')
            if line.strip():
                key, sep, value = line.partition(b':')
                if sep and key in (b'Package', b'Architecture', b'Version'):
                    require(key not in fields, 'duplicate package index field')
                    fields[key] = value.strip()
                continue
            if fields.get(b'Package') == b'hello':
                require(not found, 'duplicate hello record in noble/main')
                require(fields.get(b'Architecture') == b'amd64' and
                        fields.get(b'Version') == HELLO_VERSION.encode(),
                        f'expected hello={HELLO_VERSION} for amd64 in noble/main')
                found = True
            if not line:
                break
            fields.clear()
    require(found, 'missing hello record in noble/main')
    version = 'Mozilla Firefox ' + MANIFEST['firefox_version']
    for name in ('firefox-version.txt', 'firefox-unprivileged-version.txt'):
        require(version in read(root / name).splitlines(), f'expected {version} in {name}')
    help_text = read(root / 'tigervnc-help.txt')
    for option in VNC_OPTIONS:
        require(re.search(r'\b' + option + r'\b', help_text), f'missing TigerVNC option {option}')


def libraries(root):
    records = json.loads(read(root / 'mke2fs-libraries.json'), object_pairs_hook=unique)
    require(type(records) is list and 1 <= len(records) <= 32, 'invalid library records')
    loaders = set()
    for row in records:
        require(type(row) is dict and row.keys() == {'loader_path', 'resolved_path', 'bytes', 'sha256'}
                and type(row['bytes']) is int and 0 < row['bytes'] <= 64 * MIB, 'invalid library record')
        for field in ('loader_path', 'resolved_path'):
            value = row[field]
            require(type(value) is str and value.startswith('/') and '..' not in Path(value).parts
                    and str(Path(value)) == value, 'invalid library path')
        loaders.add(row['loader_path'])
    require(len(loaders) == len(records) and sum(r['bytes'] for r in records) <= 128 * MIB,
            'duplicate or oversized libraries')
    require(sums(root / 'mke2fs-libraries.sha256') == unique((r['resolved_path'], r['sha256']) for r in records),
            'library checksum set mismatch')
    observed = set()
    layout = []
    for line in read(root / 'mke2fs-ldd.txt').splitlines(keepends=True):
        match = re.fullmatch(r'(?:\S+ => )?(/\S+|linux-vdso\.so\.\d+) \(0x[0-9a-fA-F]+\)', line.strip())
        require(match, 'unknown ldd record')
        # Mask only the validated trailing address. Preserve even line
        # endings, whitespace, sonames, row order and the virtual DSO.
        prefix, _, address = line.rpartition(' (0x')
        layout.append((prefix, address.partition(')')[2]))
        if match[1].startswith('/'):
            observed.add(match[1])
    require(observed == loaders, 'ldd dependency mismatch')
    return layout


def normalization(path, digest):
    report = json.loads(read(path), object_pairs_hook=unique)
    fixed = dict(version=1, epoch=MANIFEST['source_date_epoch'], tools=TOOLS, fsck_clean=True,
                 reproducibility_verified=False, image_after_sha256=digest)
    counts = {'allocated_inodes', 'normalized_inodes', 'kbytes_written_before', 'kbytes_written_after'}
    hashes = {'image_before_sha256', 'preserved_bytes_sha256'}
    require(type(report) is dict and report.keys() == fixed.keys() | counts | hashes
            and all(type(report[k]) is type(v) and report[k] == v for k, v in fixed.items())
            and all(type(report[k]) is int and 0 <= report[k] < 2**64 for k in counts)
            and 1 <= report['normalized_inodes'] <= report['allocated_inodes'] <= 131072
            and all(type(report[k]) is str and re.fullmatch(HEX, report[k]) for k in hashes),
            f'invalid normalization {path}')
    return report


def candidate(root, agent):
    require(read(root / 'exit-code') == '0\n', f'unsuccessful builder {root}')
    checks = sums(root / 'SHA256SUMS')
    require(checks.keys() == SUMS, 'SHA256SUMS file set mismatch')
    build = sums(root / 'build-inputs.sha256')
    keys = KEYRINGS & build.keys()
    require(keys and build.keys() == LOCAL | keys | {CA, MK}, 'build-inputs file set mismatch')
    require(all(checks[k] == build[k] for k in LOCAL & SUMS), 'build-inputs inconsistent')
    digests = {**checks, **build}
    for name, pin in {**PINS, 'guest-agent': agent}.items():
        require(digests[name] == pin, f'pin mismatch {name}')
    manifest = json.loads(read(root / 'build-manifest.json'), object_pairs_hook=unique)
    expected = dict(MANIFEST, root_bytes=IMAGES['root.ext4'], data_bytes=IMAGES['data.ext4'],
                    inputs={k: checks[k] for k in INPUTS})
    require(manifest == expected and all(type(manifest[k]) is type(v) for k, v in expected.items()),
            'manifest mismatch')
    apt = sums(root / 'apt-inputs.sha256')
    require(apt.keys() == apt_files(root), 'apt-inputs file set mismatch')
    for name in sorted(SUMS | LOCAL | apt.keys()):
        verify(root / name, apt[name] if name in apt else digests[name])
    packages(root)
    workflow_inputs(root)
    pins = snapshot_pins()
    for name, key in SNAPSHOT_FILES.items():
        # verify() already checked the candidate checksum against the file bytes.
        require(apt[name] == pins[key]['sha256'] and (root / name).stat().st_size == pins[key]['bytes'],
                f'snapshot pin mismatch {key}')
    layout = libraries(root)
    reports = {name: normalization(root / (name + '.normalization.json'), checks[name]) for name in IMAGES}
    for name in ('SHA256SUMS', 'build-manifest.json'):
        digests[name] = hashlib.sha256(read(root / name).encode()).hexdigest()
    return digests, reports, apt, layout


def changes(a, b):
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))


def compare(left, right, agent):
    require(re.fullmatch(HEX, agent), 'expected lowercase SHA-256')
    for root in (left, right):
        require(root.resolve(strict=True) == root.absolute() and root.is_dir()
                and re.fullmatch(r'candidate-[A-Za-z0-9]{8}', root.name), f'invalid candidate path {root}')
    require(left.name != right.name and not left.samefile(right), 'same candidate')

    def checked(root):
        try:
            return candidate(root, agent)
        except ValueError as error:
            raise ValueError(f'{root.name}: {error}') from error

    a, ar, aa, al = checked(left)
    b, br, ba, bl = checked(right)
    diff = set(changes(a, b))
    metadata = REPORTS | {'SHA256SUMS', 'build-manifest.json', 'build-inputs.sha256',
                          'mke2fs-ldd.txt', 'apt-inputs.sha256'}
    apt_diff = changes(aa, ba)
    ldd = 'identical'
    if 'mke2fs-ldd.txt' in diff:
        ldd = 'addresses_only' if al == bl else 'other_differences'
    return {
        'qualified': False, 'reproducibility_verified': False,
        'candidates': {left.name: a, right.name: b},
        'image_differences': sorted(diff & IMAGES.keys()),
        'input_differences': sorted(diff - metadata - IMAGES.keys()),
        'apt_differences': apt_diff,
        'metadata_differences': sorted(diff & metadata),
        'ldd_comparison': ldd,
        'normalization_differences': {k: changes(ar[k], br[k]) for k in IMAGES},
        'identical': not diff and not apt_diff,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('left', type=Path)
    parser.add_argument('right', type=Path)
    parser.add_argument('--guest-agent-sha256', required=True)
    args = parser.parse_args()
    try:
        result = compare(args.left, args.right, args.guest_agent_sha256)
    except (ValueError, OSError, RecursionError) as error:
        print(f'Invalid evidence: {error}', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result['identical'] else 1


if __name__ == '__main__':
    sys.exit(main())
