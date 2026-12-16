#!/usr/bin/env python3
"""Stage one non-secret release-N input from stdin. No execution or replacement.

Run with Python 3.12 -I -B. See docs/runbooks/release-n-staging.md for the
independent length and digest, private directory and single-writer assumptions.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import secrets
import signal
import stat
import sys


CHUNK = 64 << 10
MAX_BYTES = 8 << 30
ANDROID_METADATA = {'SHA256SUMS', 'android-profile.json'}
INPUTS = {'approval.json', 'observed.json', 'preflight-snapshot.json', 'firecracker', 'jailer', 'kernel', 'rootfs',
          'data_disk', 'initrd', 'release-signing-test.pub.pem', 'verify-bootstrap-v4.py',
          'guest-bootstrap', 'node-agent', 'shapebox'} | ANDROID_METADATA
DIST = re.compile(r'shapebox-v0\.0\.0-lab\+m5\.[0-9a-f]{8}-linux-amd64\.(tar\.gz|manifest\.json|manifest\.sig|shapebox)')


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


@contextmanager
def private_directory(path, uid):
    # Walk from / without normalizing away links or '..'. Allow a root-owned
    # sticky ancestor such as /tmp, never a shared writable final directory.
    parts = path.split('/')
    require(parts[0] == '' and len(parts) > 1 and not {'', '.', '..'}.intersection(parts[1:]),
            'expected a canonical absolute directory')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open('/', flags)
    try:
        for part in parts[1:]:
            parent = os.fstat(directory)
            sticky = parent.st_uid == 0 and parent.st_mode & stat.S_ISVTX
            require(parent.st_uid in (0, uid) and (sticky or not parent.st_mode & 0o022),
                    'unsafe ancestor')
            previous, directory = directory, os.open(part, flags, dir_fd=directory)
            os.close(previous)
        info = os.fstat(directory)
        require(info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700, 'unsafe stage owner or mode')
        yield directory
    finally:
        os.close(directory)


def same_name(directory, name, fd):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(os.path.samestat(info, os.fstat(fd)), 'staged inode changed')


@contextmanager
def temporary(directory):
    if sys.platform == 'linux':
        # No pathname to exchange or clean up, even on abrupt process death.
        # O_EXCL with O_TMPFILE would prohibit the eventual link.
        fd = os.open('.', os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory)
        name = None
    elif sys.platform == 'darwin':
        name = '.incoming-' + secrets.token_hex(16)
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600, dir_fd=directory)
    else:
        raise Refused('unsupported staging platform')
    try:
        yield fd, name
    finally:
        try:
            if name is not None:
                # Do not delete a substituted entry, even on an earlier failure.
                same_name(directory, name, fd)
                os.unlink(name, dir_fd=directory)
        finally:
            os.close(fd)


def check_file(fd, uid, size, links):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == links and info.st_size == size, 'unsafe file metadata')


def transfer(source, fd, size, pin):
    remaining = size
    digest = hashlib.sha256()
    while remaining:
        block = source.read(min(remaining, CHUNK))
        require(block and len(block) <= min(remaining, CHUNK), 'incomplete input')
        digest.update(block)
        remaining -= len(block)
        view = memoryview(block)
        while view:
            written = os.write(fd, view)
            require(0 < written <= len(view), 'incomplete write')
            view = view[written:]
    require(source.read(1) == b'', 'expected EOF')
    require(digest.hexdigest() == pin, 'input digest mismatch')
    os.fsync(fd)
    os.lseek(fd, 0, os.SEEK_SET)
    # Verify the bytes actually staged, also bounded if the file changed.
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = os.read(fd, min(remaining, CHUNK))
        require(block, 'incomplete readback')
        remaining -= len(block)
        digest.update(block)
    require(digest.hexdigest() == pin, 'file digest mismatch')


def check_input(name, size):
    require(isinstance(name, str) and (name in INPUTS or DIST.fullmatch(name)), 'unknown input name')
    limit = 4096 if name in ANDROID_METADATA else MAX_BYTES
    require(type(size) is int and 0 < size <= limit, 'invalid byte count')


def stage(source, path, name, size, pin, *, fixture=False):
    uid = os.geteuid()
    require(fixture or uid == 0, 'root required outside offline fixtures')
    check_input(name, size)
    require(re.fullmatch('[a-f0-9]{64}', pin), 'invalid SHA-256')
    with private_directory(path, uid) as directory, ExitStack() as cleanup:
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused('destination exists')
        with temporary(directory) as (fd, temp):
            links = int(temp is not None)
            check_file(fd, uid, 0, links)
            transfer(source, fd, size, pin)
            with private_directory(path, uid) as current:
                require(os.path.samestat(os.fstat(directory), os.fstat(current)), 'stage replaced')
            check_file(fd, uid, size, links)
            # linkat is the no-replace operation, even if a destination appeared
            # after the early refusal. Only follow the kernel's own descriptor.
            if temp is None:
                os.link(f'/proc/self/fd/{fd}', name, dst_dir_fd=directory, follow_symlinks=True)
            else:
                same_name(directory, temp, fd)
                os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            same_name(directory, name, fd)
            check_file(fd, uid, size, links + 1)
            # Keep the verified inode pinned while temporary() drops the
            # extra macOS name and the directory entry is synchronized.
            published = os.dup(fd)
            cleanup.callback(os.close, published)
        before = os.fstat(published)
        os.fsync(directory)
        with private_directory(path, uid) as current:
            require(os.path.samestat(os.fstat(directory), os.fstat(current)), 'stage replaced')
            same_name(current, name, published)
            check_file(published, uid, size, 1)
            after = os.fstat(published)
            require(before.st_ctime_ns == after.st_ctime_ns and before.st_mtime_ns == after.st_mtime_ns,
                    'published file changed')


def interrupted(signum, frame):
    raise Refused('transfer interrupted')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--fixture', action='store_true', help='offline test directory owned by the effective user')
    parser.add_argument('--directory', required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--bytes', type=int, required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(1800)
    try:
        stage(sys.stdin.buffer.raw, args.directory, args.name, args.bytes, args.sha256, fixture=args.fixture)
    except (OSError, Refused) as exc:
        print(f'staging failed: {exc}', file=sys.stderr)
        return 2
    finally:
        signal.alarm(0)
    return 0


if __name__ == '__main__':
    sys.exit(main())
