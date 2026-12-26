#!/usr/bin/env python3
"""Verify the reviewed acceptance bundle and optionally stage only its signed launcher probe."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_build_inputs as inputs  # noqa: E402

PROBE = 'acceptance-inputs/android-api-probe.apk'
METADATA = {PROBE, 'acceptance-inputs/acceptance-plan.json', 'acceptance-inputs/probe-build-receipt.json'}


def require(ok):
    if not ok:
        raise ValueError('invalid probe bundle')


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_probe(path, receipt):
    """Use only the trusted checkout receipt. No tar member determines an output path."""
    try:
        require(set(receipt['files']) == METADATA)
        pins = dict(receipt['files'])
        pins['delivery.tar.gz'] = receipt['delivery_archive_sha256']
        pins['android-inputs.tar.gz'] = receipt['android_inputs_archive_sha256']
        size = receipt['acceptance_archive_bytes']
        require(type(size) is int and 0 < size <= 64 << 20)
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_size == size)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as raw:
            require(identity(before) == identity(os.fstat(fd)))
            require(hashlib.file_digest(raw, 'sha256').hexdigest() == receipt['acceptance_archive_sha256'])
            raw.seek(0)
            probe = None
            with tarfile.open(fileobj=raw, mode='r|gz') as package:
                for member in package:
                    require(member.name in pins and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                            and not member.linkname and member.sparse is None and 0 < member.size <= 64 << 20)
                    expected = pins.pop(member.name)
                    with package.extractfile(member) as stream:
                        if member.name == PROBE:
                            require(member.size <= 1 << 20)
                            probe = stream.read()
                            require(len(probe) == member.size and hashlib.sha256(probe).hexdigest() == expected)
                        else:
                            require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected)
            require(not pins and probe and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()))
            return probe
    except (KeyError, TypeError, EOFError, tarfile.TarError, zlib.error) as error:
        raise ValueError('invalid probe bundle') from error


def stage(path, probe):
    require(path.is_absolute() and '..' not in path.parts)
    parent = path.parent
    require(parent.resolve(strict=True) == parent)
    directory = os.open(parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path.name, flags, 0o600, dir_fd=directory), 'wb') as out:
            require(out.write(probe) == len(probe))
            out.flush()
            os.fsync(out.fileno())
            written = os.fstat(out.fileno())
        os.fsync(directory)
        after = path.lstat()
        require(identity(written) == identity(after) and stat.S_IMODE(after.st_mode) == 0o600
                and after.st_nlink == 1 and after.st_size == len(probe))
    finally:
        os.close(directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path)
    parser.add_argument('--out', type=Path, help='new absolute APK path inside a private directory')
    args = parser.parse_args(argv)
    try:
        probe = read_probe(args.bundle, json.loads(inputs.RECEIPT.read_bytes()))
        if args.out is not None:
            stage(args.out, probe)
    except (OSError, ValueError, RuntimeError, RecursionError):
        print(json.dumps({'refused': 'probe bundle verification or staging failed'}), file=sys.stderr)
        return 2
    print(json.dumps({'staged': args.out is not None, 'bytes': len(probe),
                      'probe_sha256': hashlib.sha256(probe).hexdigest()}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
