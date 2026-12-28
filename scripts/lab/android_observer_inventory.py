#!/usr/bin/env python3
"""Inventory reviewed Android observer sources or silently verify a staged copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


FILES = ('android_acceptance_observer.py', 'android_persistent_acceptance.py', 'android_smoke.py',
         'boot_smoke.py', 'checkpoint_smoke.py', 'lab_identity.py', 'network.py', 'runtime_ownership_fixture.py')
LIMIT = 1 << 20


def require(ok):
    if not ok:
        raise ValueError('observer inventory refused')


def inventory(rev, read):
    require(re.fullmatch('[0-9a-f]{40}', rev) and rev != '0' * 40)
    files = {}
    for name in FILES:
        raw = read(name)
        require(0 < len(raw) <= LIMIT)
        files[name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    record = dict(version=1, rev=rev, files=files)
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def source(rev):
    """Use the committed bytes, independent of filters or untracked files."""
    def git(*args):
        return subprocess.run(['git', '--no-replace-objects', *args],
                              cwd=Path(__file__).resolve().parents[2], stdin=subprocess.DEVNULL,
                              capture_output=True, check=True, timeout=10).stdout

    def read(name):
        path = 'scripts/lab/' + name
        entry = git('ls-tree', '-l', rev, '--', path).split()
        require(len(entry) == 5 and entry[0] in (b'100644', b'100755') and entry[1] == b'blob'
                and entry[4] == path.encode('ascii') and entry[3].isdigit() and 0 < int(entry[3]) <= LIMIT)
        data = git('cat-file', 'blob', rev + ':' + path)
        require(len(data) == int(entry[3]))
        return data

    require(re.fullmatch('[0-9a-f]{40}', rev) and rev != '0' * 40)
    require(git('cat-file', '-t', rev) == b'commit\n')
    return inventory(rev, read)


def identity(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def verify(stage, rev, pin):
    """Trusted ancestors and exclusive staging throughout verification and use."""
    require(re.fullmatch('[0-9a-f]{64}', pin) and stage.is_absolute() and stage.resolve(strict=True) == stage)
    before = stage.lstat()
    require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid()
            and stat.S_IMODE(before.st_mode) == 0o500 and set(os.listdir(stage)) == set(FILES))
    checked = {}

    def read(name):
        path = stage / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o400
                and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= LIMIT)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
            require(identity(info) == identity(os.fstat(stream.fileno())))
            data = stream.read(LIMIT + 1)
            require(len(data) == info.st_size and identity(info) == identity(os.fstat(stream.fileno())))
        checked[path] = identity(info)
        return data

    require(hashlib.sha256(inventory(rev, read)).hexdigest() == pin)
    require(all(identity(path.lstat()) == prior for path, prior in checked.items()))
    require(identity(stage.lstat()) == identity(before) and stage.resolve(strict=True) == stage)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--rev', required=True)
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--inventory-sha256')
    args = parser.parse_args(argv)
    try:
        if args.stage is None and args.inventory_sha256 is None:
            sys.stdout.buffer.write(source(args.rev))
        else:
            require(args.stage is not None and args.inventory_sha256 is not None)
            verify(args.stage, args.rev, args.inventory_sha256)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        print('Android observer inventory refused', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
