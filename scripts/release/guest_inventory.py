"""Offline, unsigned inventory of a retained Linux base build and smoke receipt.

Only read fixed evidence files. Never execute a builder, follow paths from a
manifest, or claim that a recorded digest verifies an absent artifact.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(1, str(Path(__file__).resolve().parents[1] / 'lab'))
from compare_desktop import SNAPSHOT_FILES, snapshot_pins


REQUESTED = 'systemd-sysv udev apt ca-certificates iproute2 procps util-linux e2fsprogs curl'.split()
BASE = 'e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86'
SNAPSHOT = 'https://snapshot.ubuntu.com/ubuntu/20261111T000000Z'


class EvidenceError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise EvidenceError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit=1 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit, 'invalid evidence file')
        data = stream.read(limit + 1)
        after = os.fstat(fd)
        require(len(data) == before.st_size == after.st_size and before.st_ctime_ns == after.st_ctime_ns,
                'evidence changed while reading')
        return data


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'duplicate JSON key')
        return result

    def invalid(_):
        raise ValueError('invalid JSON number')

    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)


def record_hash(value):
    # The service-split fixture preserves the Go receipt's field order.
    return sha(json.dumps(value, separators=(',', ':'), allow_nan=False).encode())


def checksums(raw):
    result = {}
    require(raw.count(b'\n') <= 16384 and raw.endswith(b'\n'), 'invalid checksum list length')
    for line in raw.decode('ascii').split('\n')[:-1]:
        match = re.fullmatch(r'([a-f0-9]{64})  ([a-zA-Z0-9_.+%~-]+(?:/[a-zA-Z0-9_.+%~-]+)?)', line)
        require(match and match[2] not in result, 'invalid or duplicate checksum')
        result[match[2]] = match[1]
    return result


def installed_packages(tsv, requested, expected):
    require(requested.count(b'\n') == len(expected) and requested.endswith(b'\n'), 'incorrect pin count')
    require(tsv.count(b'\n') <= 4096 and tsv.endswith(b'\n'), 'invalid installed package list length')
    pins = {}
    for line in requested.decode('ascii').split('\n')[:-1]:
        name, sep, version = line.partition('=')
        require(sep and name not in pins, 'invalid or duplicate package pin')
        pins[name] = version
    require(list(pins) == expected, 'unexpected requested package list')
    rows = {}
    for line in tsv.decode('ascii').split('\n')[:-1]:
        parts = line.split('\t')
        require(len(parts) == 4, 'expected four dpkg columns')
        name, version, arch, status = parts
        require(status == 'ii ' and arch in ('amd64', 'all') and name not in rows
                and re.fullmatch(r'[a-z0-9][a-z0-9+.-]{1,127}', name)
                and re.fullmatch(r'[0-9][A-Za-z0-9.+:~-]{0,255}', version), 'invalid or duplicate installed package')
        rows[name] = dict(name=name, version=version, architecture=arch, requested=name in pins)
    require(all(name in rows and rows[name]['version'] == version for name, version in pins.items()),
            'requested package missing or version mismatch')
    return rows


def packages(tsv, requested, apt):
    rows = installed_packages(tsv, requested, REQUESTED)
    archives = checksums(apt)
    reviewed = snapshot_pins()
    require({k for k in archives if k.endswith('_InRelease')} ==
            {k for k in SNAPSHOT_FILES if k.endswith('_InRelease')}, 'unexpected suites')
    require(all(archives.get(path) == reviewed[name]['sha256'] for path, name in SNAPSHOT_FILES.items()),
            'snapshot index mismatch')
    for path, digest in archives.items():
        if path.startswith('apt-metadata/') or path == 'package-archives/lock':
            continue
        require(path.startswith('package-archives/') and path.endswith('.deb'), 'unexpected archive entry')
        name, version, arch = path[len('package-archives/'):-4].split('_')
        row = rows.get(name)
        require(row and 'archive_sha256' not in row and row['architecture'] == arch
                and row['version'] == version.replace('%3a', ':'), 'archive differs from installed package')
        row['archive_sha256'] = digest
    require(any('archive_sha256' in row for row in rows.values()), 'no recorded package archives')
    return [rows[name] for name in sorted(rows)]


def utc_ns(value):
    # The archived Go timestamps retain up to nine fractional digits.
    match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z', value)
    require(match, 'expected a UTC smoke timestamp')
    delta = datetime.datetime.fromisoformat(match[1]) - datetime.datetime(1970, 1, 1)
    return (delta.days * 86400 + delta.seconds) * 10**9 + int((match[2] or '').ljust(9, '0'))


def check_challenge(receipt, accepted, challenge):
    require(re.fullmatch('[a-f0-9]{32}', challenge['id'])
            and receipt['operation_id'] == accepted['challenge_id'] == challenge['id']
            and type(challenge['epoch']) is int and type(accepted['epoch']) is int
            and 0 < challenge['epoch'] == accepted['epoch'] < 2**63, 'inconsistent smoke challenge')
    # Compare historical observations, never use today's clock to decide freshness.
    issued, expires = utc_ns(challenge['issued_at']), utc_ns(challenge['expires_at'])
    start, end = utc_ns(receipt['started_at']), utc_ns(receipt['completed_at'])
    at, until = utc_ns(accepted['accepted_at']), utc_ns(accepted['valid_until'])
    require(issued <= start < end <= expires and issued <= at < expires and at < until
            and end <= at + 5 * 10**9 and end - start <= 120 * 10**9, 'inconsistent smoke chronology')


def inventory(candidate, run, kernel, firecracker):
    require(candidate.is_dir() and not candidate.is_symlink(), 'invalid candidate directory')
    evidence = {name: read(path) for name, path in (
        ('service_split', run), ('kernel', kernel), ('firecracker', firecracker),
        ('manifest', candidate / 'build-manifest.json'), ('checksums', candidate / 'SHA256SUMS'))}
    manifest = decode(evidence['manifest'])
    sums = checksums(evidence['checksums'])
    require(manifest['version'] == 1 and type(manifest['version']) is int
            and manifest['qualified'] is False and manifest['snapshot_url'] == SNAPSHOT
            and manifest['source_date_epoch'] == 1794355200 and sums['base.tar.gz'] == BASE
            and (manifest['root_bytes'], manifest['data_bytes']) == (2 << 30, 1 << 30),
            'expected a base Ubuntu 24.04 amd64 candidate')
    for name in ('packages.tsv', 'requested-package-pins.txt', 'guest-agent', 'busybox', 'build-script.sh',
                 'root.ext4.normalization.json', 'data.ext4.normalization.json'):
        require(manifest['inputs'][name] == sums[name], 'builder input digest mismatch')

    def checked(name):
        raw = read(candidate / name, 8 << 20)
        require(sha(raw) == sums[name], 'retained input digest mismatch')
        return raw

    service = decode(evidence['service_split'])
    guest = service['linux_product_candidate']
    provenance = guest['provenance']
    require(service['passed'] is True and guest['completed'] is True and guest['stage'] == 'complete'
            and provenance['manifest_sha256'] == sha(evidence['manifest']), 'candidate provenance mismatch')
    q = guest['qualification']
    receipt, accepted, challenge = q['receipt'], q['accepted'], q['challenge']
    host = receipt['host_generation']
    artifacts = host['artifacts']
    check_challenge(receipt, accepted, challenge)
    require(q['started'] is True and type(receipt['version']) is int and receipt['version'] == 2
            and receipt['success'] is True and receipt.get('error_code', '') == ''
            and receipt['scope'] == accepted['scope'] == 'linux_smoke_only'
            and receipt['profile_sha256'] == host['profile_sha256'] and host['helper_sha256'] == artifacts['helper']
            and receipt['ready'] is False and accepted['ready'] is False
            and record_hash(receipt) == accepted['receipt_sha256']
            and record_hash(host) == receipt['generation_sha256'] == q['generation']
            == accepted['generation_sha256'] == challenge['generation_sha256']
            and host['architecture'] == artifacts['architecture'] == 'amd64', 'inconsistent smoke receipt')
    for disk, artifact in (('root', 'rootfs'), ('data', 'data_disk')):
        normalization = decode(checked(disk + '.ext4.normalization.json'))
        require(normalization['fsck_clean'] is True and normalization['epoch'] == manifest['source_date_epoch']
                and normalization['image_after_sha256'] == sums[disk + '.ext4']
                == provenance[disk + '_sha256'] == artifacts[artifact], 'image provenance mismatch')

    source = decode(evidence['kernel'])['kernel']
    match = re.fullmatch(r'vmlinux-([0-9]+\.[0-9]+\.[0-9]+)', source['filename'])
    require(match and source['sha256'] == artifacts['kernel'] and re.fullmatch('[a-f0-9]{64}', source['sha256']),
            'guest kernel mismatch')
    runtime = {'kernel': dict(version=match[1], sha256=source['sha256'])}
    binaries = decode(evidence['firecracker'])['binaries']
    for name in ('firecracker', 'jailer'):
        binary = binaries[name]
        version = re.fullmatch(name.capitalize() + r' v([0-9]+\.[0-9]+\.[0-9]+)', binary['version'].partition('\n')[0])
        require(version and re.fullmatch('[a-f0-9]{64}', binary['sha256'])
                and binary['sha256'] == artifacts[name], 'runtime binary mismatch')
        runtime[name] = dict(version=version[1], sha256=binary['sha256'])
    require(runtime['firecracker']['version'] == runtime['jailer']['version'], 'runtime versions differ')
    installed = packages(checked('packages.tsv'), checked('requested-package-pins.txt'), checked('apt-inputs.sha256'))
    return dict(scope='historical_linux_smoke_only', signed=False, artifact_bytes_verified=False,
                evidence_sha256={k: sha(v) for k, v in evidence.items()}, snapshot=SNAPSHOT,
                recorded_sha256={k: sums[k] for k in ('root.ext4', 'data.ext4', 'guest-agent', 'busybox',
                                                     'base.tar.gz', 'packages.tsv', 'apt-inputs.sha256')},
                runtime=runtime, packages=installed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'service_split', 'kernel', 'firecracker'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        result = inventory(args.candidate, args.service_split, args.kernel, args.firecracker)
    except EvidenceError as exc:
        parser.error(str(exc))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        parser.error('inconsistent or unreadable guest evidence (' + type(exc).__name__ + ')')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
