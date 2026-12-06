#!/usr/bin/env python3
"""Archive and verify the exact Ubuntu packages pinned for the M3 browser image.

A rebuild of the private browser-trust image pins NSS package versions. If the
Ubuntu repository later drops those versions, the rebuild must use the archived
bytes named by browser-deps-archive.json, never a substitute version.

  browser_deps_archive.py fetch  --dir DIR   # download missing, verify, keep
  browser_deps_archive.py verify --dir DIR   # exact set, size and SHA-256

The archive directory holds only the locked .deb files. A file is installed under
its final name only after its size and SHA-256 match; an existing mismatched file
is refused, not overwritten. Transport is not trusted: every source is checked
against the same pinned digest.

Where the archive lives: nss-archive/ beside the private recipe in
~/.local/share/agents-cloud-m3-browser-deps-20261117/ on the operator Mac. It is
deliberately not in git. If that copy is lost, `fetch --dir <new empty dir>`
rebuilds it from the lock's public sources (Launchpad librarian, then the ports
pool) and keeps only bytes that match the pins. If every source is gone, the
rebuild fails closed; there is no substitute version.

Recovery rebuild (only when apt can no longer serve the pinned version). The
hashed recipe Dockerfile stays unchanged and still installs through apt. For
recovery, use a separate build context, because the recipe's .dockerignore
admits only Dockerfile and node_modules:

  1. browser_deps_archive.py verify --dir <recipe>/nss-archive
  2. Copy Dockerfile, node_modules and nss-archive/ into a fresh context. Replace
     the apt RUN line with:
       COPY nss-archive/ /tmp/nss-archive/
       RUN dpkg -i /tmp/nss-archive/libnss3_3.98-1ubuntu0.3_arm64.deb \
             /tmp/nss-archive/libnss3-tools_3.98-1ubuntu0.3_arm64.deb \
        && dpkg-query -W libnss3-tools libnss3 > /opt/nss-package-versions.txt \
        && rm -rf /tmp/nss-archive
  3. Build with `docker build --network none` from the digest-pinned base.
     Nothing is fetched; the only package bytes added are the verified pins.

dpkg does not check signatures. The trust anchor is step 1: the sha256 pins,
which were traced from the gpgv-verified noble-updates InRelease. A recovered
image has new layers and so a new image digest. It needs a fresh receipt and
probe before reuse, and it does not inherit the 2026-11-17 receipt's image
digest.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import urllib.request
from pathlib import Path

LOCK = Path(__file__).with_name('browser-deps-archive.json')
FILENAME = re.compile(r'^[a-z0-9][a-z0-9.+-]*_[0-9][A-Za-z0-9.+~-]*_(arm64|amd64|all)\.deb$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
CHUNK = 1 << 16


class ArchiveError(Exception):
    pass


def load_lock(path=LOCK):
    lock = json.loads(Path(path).read_text())
    if lock.get('version') != 1 or not isinstance(lock.get('packages'), list) or not lock['packages']:
        raise ArchiveError('unsupported lock')
    seen = set()
    for p in lock['packages']:
        name = p.get('filename')
        if not isinstance(name, str) or not FILENAME.match(name) or name in seen:
            raise ArchiveError(f'invalid package filename {name!r}')
        seen.add(name)
        if not isinstance(p.get('size'), int) or isinstance(p['size'], bool) or p['size'] <= 0:
            raise ArchiveError(f'invalid size for {name}')
        if not isinstance(p.get('sha256'), str) or not DIGEST.match(p['sha256']):
            raise ArchiveError(f'invalid sha256 for {name}')
        sources = p.get('sources')
        if not isinstance(sources, list) or not sources:
            raise ArchiveError(f'no sources for {name}')
        for url in sources:
            if not isinstance(url, str) or not re.match(r'^https?://[^/]+/', url) or url.rsplit('/', 1)[-1] != name:
                raise ArchiveError(f'invalid source for {name}')
    return lock


def _digest(fd):
    h = hashlib.sha256()
    size = 0
    while True:
        chunk = os.read(fd, CHUNK)
        if not chunk:
            return size, h.hexdigest()
        size += len(chunk)
        h.update(chunk)


def _archive_dir(directory):
    st = os.lstat(directory)
    if not stat.S_ISDIR(st.st_mode):
        raise ArchiveError('archive path is not a real directory')
    return Path(directory)


def check_file(path, package):
    """Verify one archived file without following a symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise ArchiveError(f'{package["filename"]}: cannot open without following links ({e.strerror})')
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ArchiveError(f'{package["filename"]}: not a regular file')
        size, digest = _digest(fd)
    finally:
        os.close(fd)
    if size != package['size']:
        raise ArchiveError(f'{package["filename"]}: size {size} != {package["size"]}')
    if digest != package['sha256']:
        raise ArchiveError(f'{package["filename"]}: sha256 mismatch')


def verify(directory, lock):
    root = _archive_dir(directory)
    wanted = {p['filename']: p for p in lock['packages']}
    present = set(os.listdir(root))
    missing = sorted(set(wanted) - present)
    if missing:
        raise ArchiveError('missing: ' + ', '.join(missing))
    extra = sorted(present - set(wanted))
    if extra:
        raise ArchiveError('unexpected entries: ' + ', '.join(extra))
    for name, package in sorted(wanted.items()):
        check_file(root / name, package)
    return sorted(wanted)


def _download(url, limit, opener):
    with opener(url) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ArchiveError('response exceeds pinned size')
    return data


def fetch(directory, lock, opener=None):
    """Download each missing package from its first source that matches the pin."""
    opener = opener or (lambda url: urllib.request.urlopen(url, timeout=60))
    root = _archive_dir(directory)
    fetched = []
    for package in lock['packages']:
        target = root / package['filename']
        if os.path.lexists(target):
            check_file(target, package)
            continue
        errors = []
        for url in package['sources']:
            try:
                data = _download(url, package['size'], opener)
            except Exception as e:  # each source is untrusted; try the next one
                errors.append(f'{url}: {e}')
                continue
            if len(data) != package['size'] or hashlib.sha256(data).hexdigest() != package['sha256']:
                errors.append(f'{url}: pinned digest mismatch')
                continue
            fd, temp = tempfile.mkstemp(prefix='.partial-', dir=root)
            try:
                with os.fdopen(fd, 'wb') as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(temp, 0o444)
                check_file(temp, package)
                os.link(temp, target)  # never replaces an entry created meanwhile
            finally:
                os.unlink(temp)
            fetched.append(package['filename'])
            break
        else:
            raise ArchiveError(f'{package["filename"]}: no source matched the pin: ' + '; '.join(errors))
    verify(root, lock)
    return fetched


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('fetch', 'verify'))
    parser.add_argument('--dir', required=True)
    parser.add_argument('--lock', default=str(LOCK))
    args = parser.parse_args(argv)
    try:
        lock = load_lock(args.lock)
        if args.command == 'fetch':
            fetched = fetch(args.dir, lock)
        else:
            fetched = []
        verified = verify(args.dir, lock)
    except (ArchiveError, OSError, ValueError) as e:
        print(json.dumps({'ok': False, 'error': str(e)}))
        return 1
    print(json.dumps({'ok': True, 'fetched': fetched, 'verified': verified}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
