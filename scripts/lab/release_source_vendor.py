"""Replay the control-plane browser inventory from local Git after check_notices."""
import hashlib
import re

from release_source_manifest import git
from release_source_notices import (LICENCES, PAKO_README, PROVENANCE, PUBLIC_PATHS, RFB,
                                    VENDOR, XTERM_MANIFEST, _check_patch, _document, _index,
                                    _source_versions, check_notices)


def _vendor_tree(commit):
    # Read unquoted paths from the repository root, even when invoked in a subdirectory.
    raw = git('ls-tree', '-r', '-z', '--full-tree', '-l', commit, '--', VENDOR)
    if not raw.endswith(b'\0'):
        raise ValueError('missing or incomplete Git vendor tree')
    entries = {}
    for row in raw[:-1].split(b'\0'):
        meta, _, path = row.partition(b'\t')
        match = re.fullmatch(rb'100(?:644|755) blob ([a-f0-9]{40}) +([0-9]{1,8})', meta)
        name = path.decode('utf-8')
        if (not match or not name.startswith(VENDOR) or name in entries
                or any(part in ('', '.', '..') for part in name.split('/'))):
            raise ValueError('invalid Git vendor entry')
        size = int(match[2])
        if size > 64 << 20:
            raise ValueError('oversized Git vendor blob')
        entries[name] = (match[1].decode('ascii'), size)
    return entries


def check_vendor(commit, public, spdx_bytes):
    """Count payloads whose Git bytes match both provenance and SPDX at this revision."""
    if not isinstance(commit, str) or not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('expected full source commit')
    if (not isinstance(public, dict) or set(public) != set(PUBLIC_PATHS)
            or not all(isinstance(value, bytes) for value in public.values())):
        raise ValueError('invalid reviewed inputs')

    hashes = {path: hashlib.sha256(public[path]).hexdigest() for path in (RFB, *LICENCES, PAKO_README)}
    _check_patch(public, hashes)
    _source_versions(public, hashes)
    metadata = {XTERM_MANIFEST, PROVENANCE}
    files = _index(_document(spdx_bytes).get('files'), 'fileName')
    if metadata.intersection(hashes) or files.keys() != {'./' + path for path in hashes}:
        raise ValueError('unexpected SPDX vendor paths')

    tree = _vendor_tree(commit)
    if tree.keys() != hashes.keys() | metadata:
        raise ValueError('Git vendor paths differ from provenance')
    # Only object IDs from the pinned tree select blobs. No worktree reads.
    for path, (oid, size) in tree.items():
        data = git('cat-file', 'blob', oid)
        if len(data) != size or (path in public and data != public[path]):
            raise ValueError('Git vendor blob differs from reviewed source or recorded length')
        if path in metadata:
            continue
        digest = hashlib.sha256(data).hexdigest()
        if (digest != hashes[path] or files['./' + path].get('checksums') != [
                {'algorithm': 'SHA256', 'checksumValue': digest}]):
            raise ValueError('Git vendor digest differs from provenance or SPDX')
    return len(hashes)


def check_local_browser(commit, files):
    """Compare verified metadata with local Git blobs at the manifest revision."""
    if not isinstance(commit, str) or not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('expected full source commit')
    source = {path: git('cat-file', 'blob', commit + ':' + path) for path in PUBLIC_PATHS}
    for path in ('LICENSE', 'NOTICE'):
        if files.get(path) != source[path]:
            raise ValueError('project file differs from source')
    spdx = files['sbom/control-plane.spdx.json']
    checks = check_notices(commit, source, files['THIRD_PARTY_NOTICES'], spdx)
    return dict(browser_licences=checks['browser_licences'],
                vendor_payloads=check_vendor(commit, source, spdx))
