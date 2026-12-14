"""Compare two pinned LW13 regular-file manifests offline. No host collection."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys


LIMIT = 16 << 20
MAX_FILES = 65536
SCHEMA = 'lw13-regular-files/v1'
IDENTITY = ('revision', 'machine_id_hash', 'fleet_sha256')
EMPTY = hashlib.sha256(b'').hexdigest()


def require(condition):
    if not condition:
        raise ValueError('inconsistent journal inventory')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and 0 < first.st_size <= LIMIT)
        raw = stream.read(LIMIT + 1)
        last = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        require(os.path.samestat(last, current) and first.st_size == len(raw) == last.st_size == current.st_size
                and first.st_ctime_ns == last.st_ctime_ns == current.st_ctime_ns)
        return raw


def inventory(raw, pin, phase):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and hashlib.sha256(raw).hexdigest() == pin)
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    fields = {'schema', 'phase', 'boot_id', 'files', *IDENTITY}
    if phase == 'after':
        fields.add('before_sha256')
    require(type(doc) is dict and doc.keys() == fields and doc['schema'] == SCHEMA and doc['phase'] == phase)
    require(digest(doc['machine_id_hash']) and digest(doc['fleet_sha256']))
    require(type(doc['revision']) is str and re.fullmatch('[a-f0-9]{40}', doc['revision']))
    require(type(doc['boot_id']) is str and re.fullmatch('[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}', doc['boot_id'])
            and doc['boot_id'] != '00000000-0000-0000-0000-000000000000')
    require(type(doc['files']) is list and len(doc['files']) <= MAX_FILES)
    files = {}
    for row in doc['files']:
        require(type(row) is dict and row.keys() == {'path', 'size', 'mode', 'nlink', 'sha256'})
        path = row['path']
        require(type(path) is str and path.isprintable() and '\\' not in path and len(path.encode()) < 4096)
        parts = path.split('/')
        require(len(parts) <= 128 and all(p not in ('', '.', '..') and len(p.encode()) <= 255 for p in parts))
        require(path not in files and digest(row['sha256']))
        require(type(row['size']) is int and 0 <= row['size'] < 2**63)
        require((row['size'] == 0) == (row['sha256'] == EMPTY))
        require(type(row['mode']) is int and 0 <= row['mode'] <= 0o7777)
        require(type(row['nlink']) is int and 1 <= row['nlink'] < 2**63)
        files[path] = row
    # Regular files cannot also be parent directories. Check both row orders.
    for path in files:
        require(all(path[:i] not in files for i, char in enumerate(path) if char == '/'))
    return doc, files


def compare(before_raw, after_raw, before_sha256, after_sha256):
    first, before = inventory(before_raw, before_sha256, 'before')
    last, after = inventory(after_raw, after_sha256, 'after')
    require(before and first['boot_id'] != last['boot_id'] and last['before_sha256'] == before_sha256)
    require(all(first[key] == last[key] for key in IDENTITY))
    counts = dict(added=len(after.keys() - before.keys()), missing=len(before.keys() - after.keys()),
                  shorter=0, longer=0, replaced_same_size=0, metadata_only=0, unchanged=0)
    for path in before.keys() & after.keys():
        left, right = before[path], after[path]
        if left['size'] != right['size']:
            require(left['sha256'] != right['sha256'])
            counts['shorter' if right['size'] < left['size'] else 'longer'] += 1
        elif left['sha256'] != right['sha256']:
            counts['replaced_same_size'] += 1
        elif left != right:
            counts['metadata_only'] += 1
        else:
            counts['unchanged'] += 1
    return dict(before_sha256=before_sha256, after_sha256=after_sha256, counts=counts,
                identical_files=counts['unchanged'] == len(before) == len(after))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('before')
    parser.add_argument('after')
    parser.add_argument('--before-sha256', required=True)
    parser.add_argument('--after-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        result = compare(read(args.before), read(args.after), args.before_sha256, args.after_sha256)
    except (OSError, ValueError, RecursionError):
        print('Journal inventory unreadable, inconsistent or unpinned.', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result['identical_files'] else 1


if __name__ == '__main__':
    sys.exit(main())
