#!/usr/bin/env python3
"""Reconstruct a pinned Ubuntu snapshot from authenticated protected metadata."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import sys

from verified_package_cache import check, directory, read, unique

KEYRING_SHA256 = '80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31'
SIGNER = 'F6ECB3762474EDA9D21B7022871920D1991BC93C'
SUITES = ('noble', 'noble-updates', 'noble-security')
COMPONENTS = ('main', 'universe')


def release_fields(raw):
    fields = {}; name = None
    for line in raw.decode('utf-8').splitlines():
        if line.startswith((' ', '\t')):
            check(name is not None, 'orphan Release continuation')
            fields[name] += '\n' + line.strip()
        else:
            check(':' in line, 'malformed Release field')
            name, value = line.split(':', 1)
            check(name and name not in fields, 'duplicate Release field')
            fields[name] = value.strip()
    return fields


def release_hashes(raw, suite):
    fields = release_fields(raw)
    check(fields.get('Suite') == suite and fields.get('Codename') == 'noble' and
          fields.get('Origin') == fields.get('Label') == 'Ubuntu', 'foreign Release identity')
    check('amd64' in fields.get('Architectures', '').split() and
          set(COMPONENTS) <= set(fields.get('Components', '').split()), 'missing Release capabilities')
    hashes = {}
    for line in fields.get('SHA256', '').splitlines():
        if not line: continue
        parts = line.split(); check(len(parts) == 3, 'invalid Release SHA256 row')
        sha, size, name = parts
        import re
        check(re.fullmatch('[0-9a-f]{64}', sha) and size.isdigit() and not Path(name).is_absolute() and
              '..' not in Path(name).parts and name not in hashes, 'unsafe or duplicate Release path')
        hashes[name] = {'sha256': sha, 'bytes': int(size)}
    return hashes


def keyring(path):
    path = Path(path); directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o022 and 0 < s.st_size <= 4 << 20, 'unsafe archive keyring')
        check(hashlib.sha256(f.read((4 << 20) + 1)).hexdigest() == KEYRING_SHA256, 'archive keyring pin differs')


def verify_signature(path, archive_keyring):
    with tempfile.TemporaryDirectory(prefix='snapshot-signature-') as tmp:
        output = Path(tmp) / 'Release'
        p = subprocess.run(['gpgv', '--keyring', str(archive_keyring), '--status-fd', '1', '--output', str(output), str(path)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        check(p.returncode == 0 and len(p.stdout) <= 65536 and len(p.stderr) <= 65536, 'snapshot signature failed')
        signatures = [line.split() for line in p.stdout.decode().splitlines() if line.startswith('[GNUPG:] VALIDSIG ')]
        check(len(signatures) == 1 and signatures[0][2] == SIGNER and signatures[0][-1] == SIGNER, 'snapshot signer differs')
        check(output.stat().st_size <= 2 << 20, 'Release exceeds bound')
        return output.read_bytes()


def prepare(source, destination, archive_keyring):
    source, destination = Path(source), Path(destination)
    directory(source, True); directory(destination.parent)
    check(not destination.exists() and not destination.is_symlink(), 'snapshot destination exists')
    pins = json.loads(Path(__file__).with_name('linux_snapshot_pins.json').read_text(), object_pairs_hook=unique)
    manifest = read(source/'manifest.json', 1 << 20)
    check(json.loads(manifest, object_pairs_hook=unique) == pins, 'snapshot manifest differs from reviewed pins')
    check({p.name for p in source.iterdir()} == set(pins['files']) | {'manifest.json'}, 'unknown snapshot cache entry')
    keyring(archive_keyring)
    # All nine exact content pins precede signature or repository publication.
    for name, pin in pins['files'].items():
        data = read(source/name, 128 << 20)
        check(len(data) == pin['bytes'] and hashlib.sha256(data).hexdigest() == pin['sha256'], 'snapshot content pin differs')
    for suite in SUITES:
        hashes = release_hashes(verify_signature(source/(suite+'.InRelease'), archive_keyring), suite)
        for component in COMPONENTS:
            check(hashes.get(component+'/binary-amd64/Packages') == pins['files'][suite+'.'+component+'.Packages'],
                  'Packages not bound by signed Release')
    destination.mkdir(mode=0o755)
    for suite in SUITES:
        for name, relative in [(suite+'.InRelease', 'dists/'+suite+'/InRelease')] + [
                (suite+'.'+c+'.Packages', 'dists/'+suite+'/'+c+'/binary-amd64/Packages') for c in COMPONENTS]:
            data = read(source/name, 128 << 20)
            check(len(data) == pins['files'][name]['bytes'] and hashlib.sha256(data).hexdigest() == pins['files'][name]['sha256'], 'snapshot changed before publication')
            out = destination/relative
            out.parent.mkdir(parents=True, exist_ok=True)
            for parent in [out.parent, *out.parent.parents]:
                if parent == destination.parent: break
                parent.chmod(0o755)
            with open(out, 'xb') as f:
                os.chmod(f.name, 0o644); f.write(data)
    return {'version':1, 'snapshot':pins['snapshot'], 'acquisition':'verified-local-file-repository',
            'upstream':'https://snapshot.ubuntu.com/ubuntu/'+pins['snapshot'],
            'manifest_sha256':hashlib.sha256(manifest).hexdigest(), 'keyring_sha256':KEYRING_SHA256,
            'signer':SIGNER, 'files':pins['files'], 'signed_release_package_binding_verified':True}


if __name__ == '__main__':
    check(len(sys.argv) == 4, 'usage: verified_snapshot_cache.py CACHE NEW_REPOSITORY ARCHIVE_KEYRING')
    print(json.dumps(prepare(*sys.argv[1:])))
