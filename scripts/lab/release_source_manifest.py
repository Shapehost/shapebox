"""Read source-publication evidence after successful shapebox release extract.

Supply the independently recorded digest of the authenticated manifest and
the private, quiescent extraction directory. This offline reader checks the
eight files used for source comparison. Signature, archive and SPDX verification
remain the responsibility of the release verifier.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


_FIELDS = ('format', 'product', 'version', 'source_commit', 'go_version', 'os', 'arch', 'key_id', 'archive', 'files')
BINARIES = ('control-plane', 'control-plane-recovery', 'guest-agent', 'node-agent', 'shapebox')
_LIMITS = {
    'LICENSE': 64 << 10,
    'NOTICE': 64 << 10,
    'THIRD_PARTY_NOTICES': 128 << 20,
    **{'sbom/' + name + '.spdx.json': 4 << 20 for name in BINARIES},
}


def git(*args):
    return subprocess.run(['git', '--no-replace-objects', *args], check=True,
                          timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=dict(os.environ, GIT_NO_LAZY_FETCH='1')).stdout


def regular_blob(commit, source, limit, *, expected_size=None):
    """Read one bounded, regular source file at the authenticated revision."""
    if not isinstance(commit, str) or not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('expected full source commit')
    # A symlink also has Git type blob. Check mode and size before cat-file.
    row = git('ls-tree', '--full-tree', '-l', '-z', commit, '--', source)
    meta, _, path = row.partition(b'\t')
    match = re.fullmatch(rb'100(?:644|755) blob ([a-f0-9]{40}) +([0-9]{1,8})', meta)
    if not match or path != source.encode('ascii') + b'\0':
        raise ValueError('missing or invalid source file')
    size = int(match[2])
    if not 1 <= size <= limit or (expected_size is not None and size != expected_size):
        raise ValueError('invalid source file size')
    raw = git('cat-file', 'blob', match[1].decode('ascii'))
    if len(raw) != size:
        raise ValueError('source blob size mismatch')
    return raw


def read_manifest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('expected manifest file')
        return f.read((64 << 10) + 1)


def _digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)


def _version(value):
    if not isinstance(value, str) or len(value) > 128:
        return False
    match = re.fullmatch(r'v(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}'
                         r'(?:-([0-9A-Za-z-]+(?:[.][0-9A-Za-z-]+)*))?'
                         r'(?:[+][0-9A-Za-z-]+(?:[.][0-9A-Za-z-]+)*)?', value)
    if not match:
        return False
    return all(not (part.isdigit() and len(part) > 1 and part.startswith('0'))
               for part in (match.group(1) or '').split('.'))


def _entries(files):
    if not isinstance(files, list) or not 1 <= len(files) <= 64:
        raise ValueError('invalid manifest file list')
    entries = {}
    total = 0
    previous = ''
    for entry in files:
        if not isinstance(entry, dict) or tuple(entry) != ('path', 'size', 'sha256', 'mode'):
            raise ValueError('invalid manifest entry')
        name, size, mode = entry['path'], entry['size'], entry['mode']
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._+/-]{1,100}', name)
                or name <= previous or any(part in ('', '.', '..') for part in name.split('/'))
                or any(name.startswith(path + '/') for path in entries)
                or type(size) is not int or not 0 <= size <= 128 << 20 or not _digest(entry['sha256'])
                or type(mode) is not int or mode not in (0o644, 0o755)):
            raise ValueError('invalid manifest path or metadata')
        total += size
        previous = name
        entries[name] = entry
    if total > 512 << 20 or not _LIMITS.keys() <= entries.keys():
        raise ValueError('oversized release or missing source evidence')
    binaries = {name[4:] for name in entries if name.startswith('bin/')}
    sboms = {name for name in entries if name.startswith('sbom/')}
    if (binaries != set(BINARIES)
            or sboms != {'sbom/' + binary + '.spdx.json' for binary in binaries}):
        raise ValueError('manifest binary and SBOM entries differ')
    for name in sboms | _LIMITS.keys():
        if entries[name]['mode'] != 0o644 or not 1 <= entries[name]['size'] <= _LIMITS[name]:
            raise ValueError('invalid evidence size or mode')
    return entries


def _read(directory, name, entry, mode=0o644):
    # Only caller-independent literal names from _LIMITS or BINARIES are opened.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != mode or info.st_size != entry['size']):
            raise ValueError('unexpected extracted evidence metadata')
        data = stream.read(entry['size'] + 1)
    if len(data) != entry['size'] or hashlib.sha256(data).hexdigest() != entry['sha256']:
        raise ValueError('extracted evidence differs from authenticated manifest')
    return data


def check_manifest(manifest: bytes, manifest_sha256: str, extracted: Path) -> tuple[str, dict[str, bytes]]:
    """Return the full source commit and eight byte strings or raise ValueError."""
    if (not isinstance(manifest, bytes) or len(manifest) > 64 << 10 or not _digest(manifest_sha256)
            or hashlib.sha256(manifest).hexdigest() != manifest_sha256):
        raise ValueError('invalid authenticated manifest digest or size')
    try:
        record = json.loads(manifest.decode('ascii'))
        # Exact re-encoding also rejects duplicate fields and extra whitespace.
        canonical = json.dumps(record, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    except (ValueError, RecursionError) as error:
        raise ValueError('invalid manifest JSON') from error
    if (not isinstance(record, dict) or tuple(record) != _FIELDS or canonical != manifest
            or type(record['format']) is not int or record['format'] != 4 or record['product'] != 'shapebox'
            or record['go_version'] != 'go1.27.3' or record['os'] != 'linux' or record['arch'] != 'amd64'
            or not _digest(record['key_id']) or not isinstance(record['source_commit'], str)
            or not re.fullmatch('[0-9a-f]{40}', record['source_commit'])):
        raise ValueError('expected canonical format 4 shapebox manifest')
    version, archive = record['version'], record['archive']
    if (not _version(version)
            or not isinstance(archive, dict) or tuple(archive) != ('name', 'size', 'sha256')
            or len(version) + len('shapebox--linux-amd64.tar.gz') > 100
            or archive['name'] != f'shapebox-{version}-linux-amd64.tar.gz'
            or type(archive['size']) is not int or not 1 <= archive['size'] <= 256 << 20
            or not _digest(archive['sha256'])):
        raise ValueError('invalid release archive metadata')
    entries = _entries(record['files'])
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    try:
        root = os.open(extracted, flags)
        try:
            result = {name: _read(root, name, entries[name]) for name in _LIMITS if '/' not in name}
            sbom = os.open('sbom', flags, dir_fd=root)
            try:
                for binary in BINARIES:
                    filename = binary + '.spdx.json'
                    name = 'sbom/' + filename
                    result[name] = _read(sbom, filename, entries[name])
            finally:
                os.close(sbom)
        finally:
            os.close(root)
    except (OSError, TypeError) as error:
        raise ValueError('cannot read extracted release evidence') from error
    return record['source_commit'], result
