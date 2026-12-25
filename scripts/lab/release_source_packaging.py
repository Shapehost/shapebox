"""Match authenticated release packaging entries to regular blobs at the pinned revision."""
import hashlib
import re

from release_source_manifest import git


PACKAGING = (
    'systemd/shapebox-control-plane.service',
    'systemd/shapebox-control-plane-backup.service',
    'systemd/shapebox-control-plane-backup.timer',
    'sysusers.d/shapebox-control-plane.conf',
)


def check_packaging(commit, entries):
    """Use only the authenticated manifest and Git, including for metadata-only extraction."""
    if not isinstance(commit, str) or not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('expected full source commit')
    hashes = {}
    for suffix in PACKAGING:
        source = 'packaging/' + suffix
        entry = entries.get('share/' + suffix)
        if (not isinstance(entry, dict) or entry.get('mode') != 0o644
                or type(entry.get('size')) is not int or not 1 <= entry['size'] <= 64 << 10):
            raise ValueError('missing or invalid release packaging entry')
        # A symlink also has Git type blob. Check the mode and bound the
        # object size before reading any contents, even on a partial clone.
        row = git('ls-tree', '--full-tree', '-l', '-z', commit, '--', source)
        meta, _, path = row.partition(b'\t')
        match = re.fullmatch(rb'100(?:644|755) blob ([a-f0-9]{40}) +([0-9]{1,5})', meta)
        if not match or path != source.encode('ascii') + b'\0' or int(match[2]) != entry['size']:
            raise ValueError('missing or invalid packaging source')
        raw = git('cat-file', 'blob', match[1].decode('ascii'))
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) != entry['size'] or digest != entry.get('sha256'):
            raise ValueError('packaging differs from authenticated manifest')
        hashes[source] = digest
    return hashes
