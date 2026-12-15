"""Offline R8 guest builder exit wrapper. Run before the private /root disappears.

Pass only the builder's shell exit status. Inspect the sole build directory in
an otherwise empty, private /root after all writers have stopped. Never open
any marker file. A stage describes file creation, not the failing command.
See docs/reports/r8-guest-build-stage-2026-12-15.md for the invocation.
"""
import json
import os
import re
import stat
import sys


# Ordered first creations by the 10 December guest-image-build.sh. Even an
# empty log exists before the redirected command starts. Do not infer success.
MARKERS = (
    ('build.sh', 'prepare'),
    ('guest-agent', 'prepare'),
    ('base.tar.gz', 'base_fetch_or_pin'),
    ('SUMS', 'checksum_fetch'),
    ('SUMS.gpg', 'signature_fetch'),
    ('signature.log', 'base_verification_or_setup'),
    ('apt-update.log', 'apt_update_or_lookup'),
    ('requested-package-pins.txt', 'pin_write_or_seed'),
    ('apt-install.log', 'install_or_guest_setup'),
    ('root.ext4', 'root_image'),
    ('data.ext4', 'images_or_output'),
)
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def private_dir(fd):
    info = os.fstat(fd)
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700


def stage(root):
    # No glob, recursive traversal or unbounded directory listing.
    outer = os.open(root, DIRECTORY)
    try:
        if not private_dir(outer):
            return 'unknown'
        with os.scandir(outer) as entries:
            entry = next(entries, None)
            if (entry is None or next(entries, None) is not None
                    or not re.fullmatch(r'guest-build-[A-Za-z0-9]{8}', entry.name)):
                return 'unknown'
            inner = os.open(entry.name, DIRECTORY, dir_fd=outer)
        try:
            device = os.fstat(outer).st_dev
            if not private_dir(inner) or os.fstat(inner).st_dev != device:
                return 'unknown'
            last = 'prepare'
            missing = False
            for name, label in MARKERS:
                try:
                    info = os.stat(name, dir_fd=inner, follow_symlinks=False)
                except FileNotFoundError:
                    missing = True
                    continue
                if (missing or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_dev != device or info.st_uid != os.geteuid()):
                    return 'unknown'
                last = label
            return last
        finally:
            os.close(inner)
    finally:
        os.close(outer)


def main(args, root='/root'):
    if (len(args) != 1 or not re.fullmatch(r'0|[1-9][0-9]{0,2}', args[0])
            or int(args[0]) > 255):
        return 2
    status = int(args[0])
    try:
        label = 'returned_zero' if status == 0 else stage(root)
    except OSError:
        label = 'unknown'
    print(json.dumps({'builder_exit': status, 'stage': label}))
    return status


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
