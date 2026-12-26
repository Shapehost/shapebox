#!/usr/bin/env python3
"""Offline R8 extraction rehearsal for a disposable format-4 build.

Use Python 3.12 -I -B and the trusted checkout, protected TOOLS tree, trusted
OpenSSL and independent build-record digest from release-n-format4.md.
Keep TOOLS free of concurrent writers. Scratch lives beside the build and
is removed before success. Only the pinned host verifier runs the release
commands. Darwin is the default. Select Linux amd64 explicitly with --linux-go.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_build as build  # noqa: E402
from release_n_build import Refused, require  # noqa: E402

LEGACY = re.compile(rb'agents[-_ ]?cloud', re.I)


def check_tree(root, manifest, *, require_compat=False):
    inventory = build.RELEASE_FILES
    if require_compat:
        inventory = inventory | {'share/shapebox/compat.json'}
    entries = {item['path']: item for item in manifest['files']}
    require(entries.keys() == inventory and len(entries) == len(manifest['files']),
            'unexpected release inventory')
    dirs = {parent for name in entries for parent in Path(name).parents}
    # Enumerate only expected directories. A link or stray directory must
    # never redirect the walk outside the extractor's private scratch tree.
    for rel in sorted(dirs, key=lambda p: len(p.parts)):
        directory = root / rel
        st = directory.lstat()
        require(st.st_uid == os.geteuid() and st.st_mode == stat.S_IFDIR | 0o755,
                'unexpected directory metadata')
        expected = {p.name for p in dirs if p != rel and p.parent == rel}
        expected.update(Path(name).name for name in entries if Path(name).parent == rel)
        require(set(os.listdir(directory)) == expected, 'unexpected extracted names')
    for name, entry in entries.items():
        path = root / name
        st = path.lstat()
        require(st.st_uid == os.geteuid() and st.st_nlink == 1
                and st.st_mode == stat.S_IFREG | entry['mode'] and st.st_size == entry['size'],
                'unexpected extracted file metadata for ' + name)
        require(build.sha_file(path) == entry['sha256'], 'extracted digest mismatch for ' + name)
        if name.startswith('share/') or name in ('LICENSE', 'NOTICE'):
            require(not LEGACY.search(path.read_bytes()), 'legacy name in ' + name)


def rehearse(cfg, pin, run):
    record = build.check_release(cfg, run, pin)
    directory = cfg.release / 'build-a'
    mp = directory / (cfg.base + '.manifest.json')
    raw = mp.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == record['hashes']['manifest'], 'changed manifest')
    require(not LEGACY.search(raw), 'legacy name in signed manifest')
    manifest = json.loads(raw)
    args = [cfg.verifier, 'release', 'extract', '--manifest', mp, '--signature', directory / (cfg.base + '.manifest.sig'),
            '--archive', directory / record['archive_name'], '--trusted-key', cfg.release / 'release-signing-test.pub.pem',
            '--os', 'linux', '--arch', 'amd64']
    with tempfile.TemporaryDirectory(prefix='release-extract-', dir=cfg.tools) as scratch:
        dest = Path(scratch) / 'release'
        bad = run(*args, '--destination', dest, '--version', build.WRONG_VERSION, check=False)
        require(bad.returncode == 1 and not bad.stdout and 'release extract failed: invalid release artifact' in bad.stderr
                and not os.listdir(scratch), 'wrong-version extraction did not refuse cleanly')
        result = run(*args, '--destination', dest, '--version', cfg.version)
        build.check_receipt(result.stdout, dict(operation='extract', manifest=manifest), 'unexpected extract receipt')
        require(os.listdir(scratch) == ['release'], 'unexpected extractor residue')
        check_tree(dest, manifest)
    return dict(scope='offline-format4-extraction', rev=cfg.rev, version=cfg.version, record_sha256=pin,
                archive_sha256=record['hashes']['archive'], manifest_sha256=record['hashes']['manifest'],
                receipt_sha256=hashlib.sha256(result.stdout.encode()).hexdigest(),
                verified_files=len(manifest['files']), wrong_version_refused=True, scratch_removed=True,
                linux_companion_executed=False)


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('tools', 'rev', 'day', 'record-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--openssl', help='absolute trusted OpenSSL executable for the selected host')
    parser.add_argument('--linux-go', help='absolute trusted Go path to select the Linux amd64 verifier')
    args = parser.parse_args(argv)
    try:
        cfg = build.Config(LAB.parents[1], args.rev, args.day, args.tools, build.KEY_MODE,
                           openssl=args.openssl, linux_go=args.linux_go)
        out = rehearse(cfg, args.record_sha256, runner or build.Runner())
    except (Refused, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.TimeoutExpired):
        print(json.dumps({'refused': 'offline release extraction failed'}), file=sys.stderr)
        return 2
    sys.stdout.write(build.record_text(out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
