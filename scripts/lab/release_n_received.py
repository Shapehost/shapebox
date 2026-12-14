#!/usr/bin/env python3
"""Compare a received tree with a previously authenticated format-4 manifest.

Run from the trusted checkout with Python -I -B. Supply the manifest digest
and full source commit retained independently at verification. Keep both
absolute paths and their ancestors protected and free of concurrent writers.
This comparison does not authenticate signatures or execute received files.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_build as build  # noqa: E402
from release_n_build import Refused, require  # noqa: E402
from release_n_extract import LEGACY, check_tree  # noqa: E402


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate manifest key')
    return result


def compare(tree, path, pin, rev):
    require(build.SHA_RE.fullmatch(pin) and build.REV_RE.fullmatch(rev), 'invalid pins')
    require(tree.is_absolute() and path.is_absolute(), 'absolute paths required')
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
            and 0 < st.st_size <= 64 << 10, 'unexpected manifest metadata')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, 'changed manifest')
    require(not LEGACY.search(raw), 'legacy name in manifest')
    manifest = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    require(type(manifest['format']) is int and manifest['format'] == build.MANIFEST_FORMAT
            and manifest['product'] == build.PRODUCT and manifest['source_commit'] == rev
            and manifest['go_version'] == build.GO_VERSION and build.SHA_RE.fullmatch(manifest['key_id'])
            and (manifest['os'], manifest['arch']) == ('linux', 'amd64'), 'wrong release identity')
    version, archive = manifest['version'], manifest['archive']
    require(re.fullmatch(r'v[0-9][0-9A-Za-z.+-]*', version)
            and archive['name'] == f'{build.PRODUCT}-{version}-linux-amd64.tar.gz'
            and build.SHA_RE.fullmatch(archive['sha256']), 'unexpected archive identity')
    for item in manifest['files']:
        mode = 0o755 if item['path'] in build.BINARIES else 0o644
        require(type(item['mode']) is int and item['mode'] == mode
                and type(item['size']) is int and 0 <= item['size'] <= 128 << 20
                and build.SHA_RE.fullmatch(item['sha256']), 'unexpected manifest entry')
    check_tree(tree, manifest)
    return dict(scope='offline-format4-received-tree', rev=rev, version=version,
                manifest_sha256=pin, archive_sha256=archive['sha256'],
                verified_files=len(manifest['files']), linux_companion_executed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--tree', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--rev', required=True)
    args = parser.parse_args(argv)
    try:
        out = compare(args.tree, args.manifest, args.manifest_sha256, args.rev)
    except (Refused, OSError, ValueError, KeyError, TypeError, RecursionError):
        print(json.dumps({'refused': 'offline received tree comparison failed'}), file=sys.stderr)
        return 2
    sys.stdout.write(build.record_text(out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
