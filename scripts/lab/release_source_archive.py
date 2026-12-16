"""Replay a manifest-verified release archive without extracting its file tree."""
import hashlib
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import zlib

from release_source_manifest import BINARIES

_CHUNK = 64 << 10


def _gzip_reader(source, compressed_size):
    # Unlike gzip.GzipFile, stop at the first member and reject trailing bytes.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)

    def read(count):
        result = bytearray()
        while len(result) < count and not decoder.eof:
            data = decoder.unconsumed_tail or source.read(min(_CHUNK, compressed_size - source.tell()))
            if not data:
                raise ValueError('incomplete gzip member')
            result.extend(decoder.decompress(data, count - len(result)))
        if decoder.eof and (decoder.unused_data or source.read(1)):
            raise ValueError('unexpected bytes after gzip member')
        return bytes(result)

    return read


def _header(block, entry):
    # Parse one physical header only. TarFile iteration would consume extension
    # headers before we had a chance to check the manifest's exact file order.
    item = tarfile.TarInfo.frombuf(block, 'ascii', 'strict')
    if (item.type != tarfile.REGTYPE or item.name != entry['path'] or item.size != entry['size']
            or item.mode != entry['mode'] or item.uid or item.gid or item.mtime):
        raise ValueError('archive header differs from manifest')
    expected = tarfile.TarInfo(entry['path'])
    expected.mode, expected.size = entry['mode'], entry['size']
    raw = expected.tobuf(tarfile.USTAR_FORMAT, 'ascii', 'strict')
    # Go writes octal zero for both device numbers. Python leaves them empty.
    # frombuf checked the checksum over the original fields.
    if (block[:148] != raw[:148] or block[156:329] != raw[156:329] or block[345:] != raw[345:]
            or block[329:345] not in (bytes(16), b'0000000\0' * 2)
            or block[148:156] != b'%06o\0 ' % item.chksum):
        raise ValueError('unexpected USTAR metadata')


def _check_bytes(read, entry, target=None):
    digest = hashlib.sha256()
    remaining = entry['size']
    while remaining:
        data = read(min(_CHUNK, remaining))
        if not data:
            raise ValueError('short archive payload')
        digest.update(data)
        if target is not None:
            target.write(data)
        remaining -= len(data)
    if digest.hexdigest() != entry['sha256']:
        raise ValueError('archive payload differs from manifest')


def _payload(read, entry, target=None):
    _check_bytes(read, entry, target)
    padding = -entry['size'] % 512
    if read(padding) != bytes(padding):
        raise ValueError('invalid archive padding')


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def inspect_archive(archive, record, inspect):
    """Use only the ordered entries of a record already validated by check_manifest."""
    expected = record['archive']
    fd = os.open(archive, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected['size']:
            raise ValueError('invalid release archive')
        # Authenticate the compressed bytes before invoking the trusted inspector.
        _check_bytes(source.read, expected)
        if source.read(1):
            raise ValueError('release archive grew')
        source.seek(0)
        read = _gzip_reader(source, before.st_size)
        result = {}
        try:
            for entry in record['files']:
                _header(read(512), entry)
                if not entry['path'].startswith('bin/'):
                    _payload(read, entry)
                    continue
                binary = entry['path'][4:]
                if binary not in BINARIES or entry['mode'] != 0o755 or entry['size'] < 1:
                    raise ValueError('invalid binary manifest entry')
                with tempfile.NamedTemporaryFile() as copy:
                    _payload(read, entry, copy)
                    copy.flush()
                    result[binary] = inspect(binary, Path(copy.name))
            if read(1024) != bytes(1024) or read(1):
                raise ValueError('unexpected archive ending')
        except (tarfile.HeaderError, zlib.error) as error:
            raise ValueError('invalid release archive') from error
        if (_identity(before) != _identity(os.fstat(fd))
                or _identity(before) != _identity(os.stat(archive, follow_symlinks=False))):
            raise ValueError('release archive changed')
        return result
