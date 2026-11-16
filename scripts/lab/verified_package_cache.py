#!/usr/bin/env python3
"""Copy protected package seeds; admit them only against fresh signed APT metadata."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MAX_FILE = 128 << 20
MAX_TOTAL = 512 << 20


def check(ok, message):
    if not ok:
        raise ValueError(message)


def directory(path, private=False):
    path = Path(path)
    check(path.is_absolute() and '..' not in path.parts, 'absolute canonical directory required')
    for p in [path, *path.parents]:
        s = p.lstat()
        check(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
              'unsafe cache ancestor')
    if private:
        check(stat.S_IMODE(path.stat().st_mode) == 0o700, 'private cache directory required')


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
              stat.S_IMODE(s.st_mode) in (0o400, 0o600) and 0 < s.st_size <= limit,
              'unsafe cache file')
        data = f.read(limit + 1)
        end = os.fstat(f.fileno())
        check(len(data) == s.st_size and (s.st_size, s.st_mtime_ns, s.st_ctime_ns) ==
              (end.st_size, end.st_mtime_ns, end.st_ctime_ns), 'cache file changed')
        return data


def unique(pairs):
    out = {}
    for k, v in pairs:
        check(k not in out, 'duplicate manifest key')
        out[k] = v
    return out


def inventory(source):
    source = Path(source)
    directory(source, True)
    raw = read(source / 'manifest.json', 1 << 20)
    doc = json.loads(raw, object_pairs_hook=unique)
    check(type(doc) is dict and set(doc) == {'version', 'packages'} and type(doc['version']) is int and doc['version'] == 1,
          'invalid cache manifest')
    rows = doc['packages']
    check(type(rows) is list and 0 < len(rows) <= 512, 'invalid package count')
    seen = set(); total = 0
    for row in rows:
        check(type(row) is dict and set(row) == {'file', 'package', 'version', 'architecture', 'bytes', 'sha256'}, 'invalid package record')
        check(type(row['file']) is str and re.fullmatch(r'[A-Za-z0-9_.+%~-]+\.deb', row['file']) and row['file'] not in seen, 'invalid package filename')
        check(type(row['package']) is str and re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', row['package']), 'invalid package name')
        check(type(row['version']) is str and re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,128}', row['version']), 'invalid version')
        check(row['architecture'] in ('amd64', 'all') and type(row['bytes']) is int and 0 < row['bytes'] <= MAX_FILE and
              type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}', row['sha256']), 'invalid package pin')
        seen.add(row['file']); total += row['bytes']
        check(total <= MAX_TOTAL, 'cache exceeds total bound')
    check({p.name for p in source.iterdir()} == seen | {'manifest.json'}, 'unknown cache entry')
    return raw, rows


def authenticated(row, metadata):
    matches = []
    for stanza in metadata.strip().split('\n\n'):
        fields = {}
        for line in stanza.splitlines():
            if line.startswith((' ', '\t')) or ':' not in line:
                continue
            k, v = line.split(':', 1)
            check(k not in fields, 'duplicate apt field')
            fields[k] = v.strip()
        if fields.get('Package') == row['package'] and fields.get('Version') == row['version'] and fields.get('Architecture') == row['architecture']:
            matches.append(fields)
    check(matches and all(m.get('SHA256') == row['sha256'] and m.get('Size') == str(row['bytes']) for m in matches),
          'package absent or differs from current authenticated metadata')


def copy_cache(source, destination, root=None):
    raw, rows = inventory(source)
    destination = Path(destination)
    directory(destination.parent)
    check(not destination.exists() and not destination.is_symlink(), 'destination already exists')
    # Validate every seed before publishing any seed into APT archives.
    verified = []
    for row in rows:
        data = read(Path(source) / row['file'], MAX_FILE)
        check(len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row['sha256'], 'package digest differs')
        if root is not None:
            fields = subprocess.run(['dpkg-deb', '-f', str(Path(source) / row['file']), 'Package', 'Version', 'Architecture'],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=True).stdout.decode()
            expected = {'Package': row['package'], 'Version': row['version'], 'Architecture': row['architecture']}
            actual = dict(line.split(': ', 1) for line in fields.strip().splitlines())
            check(actual == expected, 'deb control fields differ from manifest')
            directory(root)
            result = subprocess.run(['chroot', str(root), 'apt-cache', 'show', row['package'] + '=' + row['version']],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=True)
            check(len(result.stdout) <= 1 << 20, 'apt metadata exceeds bound')
            authenticated(row, result.stdout.decode())
        verified.append(row)
    destination.mkdir(mode=0o700)
    for row in verified:
        data = read(Path(source) / row['file'], MAX_FILE)
        check(len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row['sha256'], 'package changed before copy')
        with open(destination / row['file'], 'xb') as out:
            os.chmod(out.name, 0o600); out.write(data)
    if root is None:
        with open(destination / 'manifest.json', 'xb') as out:
            os.chmod(out.name, 0o600); out.write(raw)
    return {'version': 1, 'manifest_sha256': hashlib.sha256(raw).hexdigest(),
            'packages': rows, 'authenticated_against_fresh_apt_metadata': root is not None}


if __name__ == '__main__':
    check(len(sys.argv) in (4, 5) and sys.argv[1] in ('stage', 'verify'), 'invalid invocation')
    mode, source, destination = sys.argv[1:4]
    check((mode == 'stage' and len(sys.argv) == 4) or (mode == 'verify' and len(sys.argv) == 5), 'invalid mode arguments')
    print(json.dumps(copy_cache(source, destination, Path(sys.argv[4]) if mode == 'verify' else None)))
