"""Unsigned SPDX projection of the Ubuntu package table in the December B.3a transfer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_inventory import checksums, require, sha


# Independently published in docs/reports/android-builder-2026-12-14.md.
TRANSFER = '94b2429123dd82948ea9540c7fafa5693da148f67094f252a0fa245ee3291010'
SIZE = 1139792372
MANIFEST = '39e809338ee225d62377ee0c72699e50b2e4b0690a4587b1132cdc901960b1b2'
ROOT = '9b4b29d9a882c510a3537c1747574031ec7a8ed0faf4e28946a88330efb4d209'

# scripts/lab/build-android-rootfs.sh runs dpkg-query before building the disks.
DOCKER = '5:29.9.3-1~ubuntu.24.04~noble'
PINS = {'docker-ce': DOCKER, 'docker-ce-cli': DOCKER, 'containerd.io': '2.4.2-3~ubuntu.24.04~noble'}
REQUESTED = set('ca-certificates systemd-sysv udev adb iproute2 iptables procps util-linux e2fsprogs kmod'.split())


def versions(raw):
    require(raw.endswith(b'\n') and raw.count(b'\n') <= 4096, 'invalid package table')
    rows = {}
    for line in raw.decode('ascii').split('\n')[:-1]:
        name, _, version = line.partition('\t')
        require(name not in rows and re.fullmatch(r'[a-z0-9][a-z0-9+.-]{1,127}', name)
                and re.fullmatch(r'[0-9][A-Za-z0-9.+:~-]{0,255}', version), 'invalid or duplicate package')
        rows[name] = version
    require(REQUESTED <= rows.keys() and PINS.items() <= rows.items(), 'missing request or incorrect package pin')
    return rows


def table(stream):
    # The complete compressed digest pins the order and uniqueness of members.
    # Stop at the table, before the builder and both ext4 disks.
    with tarfile.open(fileobj=stream, mode='r|gz') as archive:
        def member(name, limit):
            entry = archive.next()
            require(entry and entry.name == name and entry.isfile() and 0 < entry.size <= limit,
                    'unexpected archive member')
            return entry

        with archive.extractfile(member('SHA256SUMS', 4096)) as f:
            raw = f.read()
        require(sha(raw) == MANIFEST, 'wrong candidate manifest')
        pins = checksums(raw)
        require(len(pins) == 14 and pins['root.ext4'] == ROOT, 'wrong candidate')
        member('base.tar.gz', 1 << 30)
        member('docker.asc', 64 << 10)
        member('guest-agent', 64 << 20)
        with archive.extractfile(member('packages.tsv', 1 << 20)) as f:
            raw = f.read()
        require(sha(raw) == pins['packages.tsv'], 'package table digest mismatch')
        return raw


def inventory(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == SIZE, 'wrong transfer type or size')
        digest = hashlib.sha256()
        for _ in range(0, SIZE, 1 << 20):
            digest.update(stream.read(1 << 20))
        require(digest.hexdigest() == TRANSFER, 'unexpected transfer digest')
        stream.seek(0)
        raw = table(stream)
        require(os.fstat(fd).st_ctime_ns == before.st_ctime_ns, 'transfer changed during review')

    root = 'SPDXRef-AndroidGuest'
    common = dict(downloadLocation='NOASSERTION', filesAnalyzed=False, licenseConcluded='NOASSERTION',
                  licenseDeclared='NOASSERTION', copyrightText='NOASSERTION')
    packages = [dict(common, SPDXID=root, name='android-ubuntu-root.ext4', primaryPackagePurpose='OPERATING_SYSTEM',
                     checksums=[dict(algorithm='SHA256', checksumValue=ROOT)],
                     sourceInfo='Recorded root disk digest from SHA256SUMS, SHA256 ' + MANIFEST)]
    relationships = []
    for index, (name, version) in enumerate(sorted(versions(raw).items())):
        ref = 'SPDXRef-deb-' + str(index)
        source = 'dpkg-query name and version'
        if name in PINS:
            source += ', matches explicit builder pin'
        packages.append(dict(common, SPDXID=ref, name=name, versionInfo=version, sourceInfo=source))
        relationships.append(dict(spdxElementId=root, relationshipType='OTHER', relatedSpdxElement=ref,
                                  comment='Listed during guest construction before disk creation.'))
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='shapebox-android-ubuntu-guest',
                documentNamespace='https://spdx.org/spdxdocs/shapebox-android-' + TRANSFER,
                creationInfo=dict(created='1970-01-01T00:00:00Z', creators=['Tool: android_guest_inventory.py']),
                comment='Unsigned package records only. No disk inspection, ReDroid inventory, installation status '
                        'or package architecture. Package table SHA256 ' + sha(raw),
                documentDescribes=[root], packages=packages, relationships=relationships)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('transfer', type=Path)
    try:
        doc = inventory(parser.parse_args().transfer)
    except (OSError, EOFError, ValueError, KeyError, tarfile.TarError):
        parser.error('inconsistent or unreadable Android transfer')
    print(json.dumps(doc, sort_keys=True, indent=2))
