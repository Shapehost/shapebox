"""Match authenticated release packaging entries to regular blobs at the pinned revision."""
import hashlib
import re

from release_source_manifest import regular_blob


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
        raw = regular_blob(commit, source, 64 << 10, expected_size=entry['size'])
        digest = hashlib.sha256(raw).hexdigest()
        if digest != entry.get('sha256'):
            raise ValueError('packaging differs from authenticated manifest')
        hashes[source] = digest
    return hashes
