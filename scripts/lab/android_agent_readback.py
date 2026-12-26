#!/usr/bin/env python3
"""Read back the B.1 guest agent from an offline B.3a root disk.

Use a trusted Linux build guest with a complete view of its loop devices.
Keep the image unmounted and exclude other writers throughout this check.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time

ROOT_BYTES = 4 << 30
MAX_AGENT_BYTES = 64 << 20
DEBUGFS = '/usr/sbin/debugfs'
SYS_BLOCK = Path('/sys/block')
SHA = re.compile(r'[0-9a-f]{64}')
BANNER = re.compile(rb'debugfs [0-9]+\.[0-9]+\.[0-9]+ \([0-9]{1,2}-[A-Z][a-z]{2}-[0-9]{4}\)\n')


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def require_unmounted(path):
    """Refuse even an idle loop attachment, including one through a path alias."""
    for device in SYS_BLOCK.iterdir():
        if not re.fullmatch(r'loop[0-9]+', device.name):
            continue
        try:
            backing = (device / 'loop' / 'backing_file').read_text().removesuffix('\n')
        except FileNotFoundError:
            continue  # Unbound loop devices have no backing_file.
        if backing:
            image = Path('/' + backing.lstrip('/'))
            require(image != path and not image.samefile(path), 'disk attached to loop device')


def read_agent(fd):
    """Use debugfs read-only. Bound both output streams and the subprocess lifetime."""
    digest = hashlib.sha256()
    size = 0
    diagnostics = bytearray()
    deadline = time.monotonic() + 60
    command = [DEBUGFS, '-R', 'cat /usr/local/bin/guest-agent', f'/proc/self/fd/{fd}']
    with subprocess.Popen(command, pass_fds=(fd,), env={'LC_ALL': 'C'}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            with selectors.DefaultSelector() as streams:
                streams.register(process.stdout, selectors.EVENT_READ)
                streams.register(process.stderr, selectors.EVENT_READ)
                while streams.get_map():
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, 'debugfs timed out')
                    for key, _ in streams.select(remaining):
                        block = os.read(key.fd, 65536)
                        if not block:
                            streams.unregister(key.fileobj)
                        elif key.fileobj is process.stdout:
                            size += len(block)
                            require(size <= MAX_AGENT_BYTES, 'oversize guest agent')
                            digest.update(block)
                        else:
                            diagnostics.extend(block)
                            require(len(diagnostics) <= 128, 'unexpected debugfs diagnostics')
            require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'debugfs failed')
        except subprocess.TimeoutExpired as exc:
            raise Refused('debugfs timed out') from exc
        finally:
            if process.poll() is None:
                process.kill()
    require(BANNER.fullmatch(diagnostics), 'unexpected debugfs diagnostics')
    require(size > 0, 'empty guest agent')
    return digest.hexdigest()


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def readback(root, root_sha256, agent_sha256):
    require(all(isinstance(pin, str) and SHA.fullmatch(pin) for pin in (root_sha256, agent_sha256)),
            'expected lowercase SHA-256 digests')
    require(root.is_absolute() and root.resolve(strict=True) == root, 'expected canonical absolute disk path')
    before = root.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == ROOT_BYTES
            and before.st_uid == os.geteuid() and not before.st_mode & 0o022, 'unsafe root disk')
    require_unmounted(root)
    with os.fdopen(os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        fd = stream.fileno()

        def unchanged():
            require(identity(before) == identity(os.fstat(fd)) == identity(root.lstat())
                    and root.resolve(strict=True) == root, 'root disk changed')

        unchanged()
        digest = hashlib.sha256()
        remaining = ROOT_BYTES
        while remaining:
            block = stream.read(min(remaining, 1 << 20))
            require(block, 'short root disk')
            digest.update(block)
            remaining -= len(block)
        require(not stream.read(1) and digest.hexdigest() == root_sha256, 'root disk digest mismatch')
        unchanged()
        require(read_agent(fd) == agent_sha256, 'guest agent digest mismatch')
        require_unmounted(root)
        unchanged()
    return dict(root_sha256=root_sha256, guest_agent_sha256=agent_sha256, qualified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--root-sha256', required=True)
    parser.add_argument('--agent-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        result = readback(args.root, args.root_sha256, args.agent_sha256)
    except (OSError, ValueError, RuntimeError):
        print(json.dumps({'refused': 'Android root disk readback failed'}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
