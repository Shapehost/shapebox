#!/usr/bin/env python3
"""Inventory a private Linux B.1 transfer before running any transferred tool.

Exclude concurrent writers on both ends. Compare stdout independently,
then authenticate the release with release_n_build.py check.
"""
import argparse
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_build as build  # noqa: E402


def inventory(root: Path, rev: str, record_pin: str) -> bytes:
    build.require(build.REV_RE.fullmatch(rev) and build.SHA_RE.fullmatch(record_pin),
                  'invalid revision or record digest')
    base = f'{build.PRODUCT}-v0.0.0-lab+m5.{rev[:8]}-linux-amd64'
    outputs = {base + suffix for suffix in build.SUFFIXES.values()}
    record = 'release-n-build.json'
    layout = {
        '': {record, 'release-signing-test.pub.pem', 'build-a.result.json', 'build-b.result.json',
             'upgrade-check-dry.txt', 'guest-bootstrap', 'reboot-inventory-inspect', 'build.sh',
             'src.pack', 'migrations.json'},
        'tools': {'shapebox-linux-amd64'},
        'build-a': outputs,
        'build-b': outputs,
    }
    paths = {}
    for folder, files in layout.items():
        directory = root / folder
        mode = directory.lstat().st_mode
        build.require(stat.S_ISDIR(mode) and stat.S_IMODE(mode) == 0o700, 'expected private directory')
        expected = files if folder else files | (set(layout) - {''})
        build.require({p.name for p in directory.iterdir()} == expected, 'unexpected transfer contents')
        for name in files:
            path = directory / name
            info = path.lstat()
            build.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'expected single-link file')
            if folder == 'tools':
                build.require(info.st_mode & stat.S_IXUSR, 'verifier is not executable')
            paths[path.relative_to(root).as_posix()] = path

    digests = {name: build.sha_file(path) for name, path in paths.items()}
    build.require(digests[record] == record_pin, 'build record changed')
    return ''.join(f'{digests[name]}  {name}\n' for name in sorted(paths)).encode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--rev', required=True)
    parser.add_argument('--record-sha256', required=True)
    args = parser.parse_args()
    try:
        sys.stdout.buffer.write(inventory(args.release, args.rev, args.record_sha256))
    except (OSError, build.Refused) as exc:
        print(f'transfer refused: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
