"""Write three non-executable review copies to a new directory. No dispatch."""

import hashlib
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lw_observers_format4 as observers  # noqa: E402

DEST = 'lw-format4-review'
NAMES = (observers.OPS, observers.NET, observers.MEM)


def require(ok):
    if not ok:
        raise ValueError('observer export refused')


def manifest(payloads):
    require(tuple(payloads) == NAMES)
    return ''.join(f'{name} {hashlib.sha256(payloads[name]).hexdigest()}\n'
                   for name in NAMES).encode('ascii')


def private_dir(info):
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700)


def verify(directory, payloads):
    require(sorted(os.listdir(directory)) == sorted(NAMES))
    for name in NAMES:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.geteuid())
            require(f.read(len(payloads[name]) + 1) == payloads[name])
            require(os.path.samestat(info, os.stat(name, dir_fd=directory, follow_symlinks=False)))


def export(expected):
    require(not Path.cwd().is_relative_to(observers.ROOT))
    private_dir(os.stat('.'))
    payloads = observers.candidates()
    require(manifest(payloads) == expected)
    # Exclusive creation only. Never clean up through a possibly substituted path.
    os.mkdir(DEST, 0o700)
    directory = os.open(DEST, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        private_dir(os.fstat(directory))
        for name in NAMES:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            with os.fdopen(fd, 'wb') as f:
                require(f.write(payloads[name]) == len(payloads[name]))
        verify(directory, payloads)
        require(os.path.samestat(os.fstat(directory), os.lstat(DEST)))
    finally:
        os.close(directory)


def main():
    try:
        require(len(sys.argv) == 1)
        expected = sys.stdin.buffer.read(1025)
        require(0 < len(expected) <= 1024)
        export(expected)
    except (OSError, ValueError, KeyError):
        print('Observer export refused. Disregard any partial directory.', file=sys.stderr)
        return 2
    sys.stdout.buffer.write(expected)
    return 0


if __name__ == '__main__':
    sys.exit(main())
