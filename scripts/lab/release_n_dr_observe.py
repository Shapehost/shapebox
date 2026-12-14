#!/usr/bin/env python3
"""Read only the three installed format-4 control-plane program identities.

For offline fixtures until a separate lab review. Run with Python 3 -I -B,
no arguments. Standard output is the complete identity.json for
release_n_dr_review.py. No host paths or command overrides are accepted.
"""
from contextlib import ExitStack
import hashlib
import json
import os
import stat
import sys


NAMES = ('control-plane', 'control-plane-recovery', 'shapebox')
MAX_BYTES = 128 << 20  # internal/release.MaxFileBytes
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def require(condition):
    if not condition:
        raise ValueError('invalid program observation')


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def digest(fd, size):
    h = hashlib.sha256()
    while size:
        block = os.read(fd, min(size, 1 << 20))
        require(block)
        h.update(block)
        size -= len(block)
    require(not os.read(fd, 1))
    return h.hexdigest()


def collect(root, uid, gid):
    # Keep every descriptor until all three reads finish. The CLI always
    # starts at / and requires root:root. Tests use a relocated tree.
    with ExitStack() as stack:
        opened = []

        def hold(parent, name, flags):
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(before.st_uid == uid and before.st_gid == gid)
            if flags == DIRECTORY:
                require(stat.S_ISDIR(before.st_mode) and not before.st_mode & 0o022)
            else:
                require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o755
                        and before.st_nlink == 1 and 0 < before.st_size <= MAX_BYTES)
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            require(stamp(before) == stamp(os.fstat(fd)))
            opened.append((parent, name, fd, stamp(before)))
            return fd, before.st_size

        parent, _ = hold(None, root, DIRECTORY)
        for part in ('opt', 'shapebox', 'bin'):
            parent, _ = hold(parent, part, DIRECTORY)
        files = {name: hold(parent, name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW) for name in NAMES}
        pins = {'/opt/shapebox/bin/' + name: digest(fd, size) for name, (fd, size) in files.items()}
        for parent, name, fd, original in reversed(opened):
            require(stamp(os.fstat(fd)) == original == stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)))
        return {'release_sha256': pins}


def main(argv):
    try:
        require(not argv)
        result = collect('/', 0, 0)
    except (OSError, ValueError):
        print('DR program observation refused', file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
