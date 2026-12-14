"""Render a compact network launch manifest from a trusted source tar and six binaries.

Read an uncompressed source archive on stdin. Never extract it, execute bundle
code, inspect credentials, or write to the source directory. Verify the output
and the selected revision independently before any delivery.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkpoint_network_two_cycle_launcher import network_inputs, require


MIB = 1 << 20
BINS = {name for name in network_inputs() if name.startswith('bin/')}


def encode_inventory(files):
    # Preserve the exact flat format whenever it fits. A full SHA-256 takes
    # 44 bytes in padded Base64 instead of 64 in hex. Paths stay unchanged.
    def compact(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

    raw = compact(files)
    if len(raw) > MIB:
        pins = {name: base64.b64encode(bytes.fromhex(pin)).decode('ascii') for name, pin in files.items()}
        raw = compact({'sha256_base64': pins})
    require(len(raw) <= MIB, 'Compact manifest exceeds 1 MiB')
    return raw


def render(source, binaries):
    required = network_inputs()
    files = {}
    remaining = 512 * MIB

    def add(name, size, stream):
        nonlocal remaining
        require(name not in files and len(files) < 10000, 'Duplicate or excess inventory entry')
        limit = 64 * MIB if name == 'bin/lab-network-io' else 128 * MIB
        require((name not in required or size > 0) and size <= min(limit, remaining), 'Invalid file size')
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(MIB), b''):
            size -= len(block)
            require(size >= 0, 'Input grew')
            remaining -= len(block)
            digest.update(block)
        require(size == 0, 'Truncated input')
        files[name] = digest.hexdigest()

    with tarfile.open(fileobj=source, mode='r|') as archive:
        for entry in archive:
            path = Path(entry.name)
            require(path.parts and len(path.parts) <= 64 and not path.is_absolute()
                    and '..' not in path.parts and str(path) == entry.name
                    and '__pycache__' not in path.parts and path.suffix not in ('.pyc', '.pyo')
                    and path.parts[0] not in ('bin', 'source-sha256.json'), 'Unexpected source path')
            if entry.isdir():
                continue
            require(entry.isreg(), 'Expected regular source file')
            with archive.extractfile(entry) as stream:
                add(entry.name, entry.size, stream)
    require(stat.S_ISDIR(binaries.lstat().st_mode), 'Expected binary directory')
    for name in sorted(BINS):
        path = binaries / Path(name).name
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_mode & 0o111
                    and not info.st_mode & 0o022, 'Expected executable binary')
            add(name, info.st_size, stream)
            require(info.st_ctime_ns == os.fstat(stream.fileno()).st_ctime_ns
                    and os.path.samestat(info, path.lstat()), 'Changed binary')
    require(required <= files.keys(), 'Missing required source')
    return encode_inventory(files)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binaries', type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = render(sys.stdin.buffer, args.binaries)
    except (ValueError, OSError, tarfile.TarError) as error:
        parser.error(str(error))
    sys.stdout.buffer.write(raw)
