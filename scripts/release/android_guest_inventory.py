"""Unsigned SPDX projection of the Ubuntu package table in the December B.3a transfers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_inventory import checksums, require, sha


class Transfer(NamedTuple):
    size: int
    digest: str
    manifest: str
    root: str
    sorted_payloads: bool = False


# Each set comes from docs/reports/android-builder-<date>.md. Never infer
# the selected candidate from the bytes or file name under review.
DEFAULT_DATE = '2026-12-14'
TRANSFERS = {
    '2026-12-14': Transfer(
        1139792372,
        '94b2429123dd82948ea9540c7fafa5693da148f67094f252a0fa245ee3291010',
        '39e809338ee225d62377ee0c72699e50b2e4b0690a4587b1132cdc901960b1b2',
        '9b4b29d9a882c510a3537c1747574031ec7a8ed0faf4e28946a88330efb4d209'),
    '2026-12-15': Transfer(
        1139803709,
        '221413a88f38f790939ed77c7a8e7b0534c170f037afd87facf00560c77df0dc',
        'eae6b8bcf8de5e6fea65ee1a3221fe8b83859015e52b7d8c6488175892788580',
        '8fffe318415c34ef342085b8204461074588f040b403915ae50c3d3da0c2ae15'),
    '2026-12-16': Transfer(
        1139781408,
        '068ea01982e270285348f2da9719723c4ab464b4f72d013e896dc377727db3d4',
        '9d6601bd892520b4359da4e318da49b00b47753cd7e8d1d9100714d660e1ae22',
        '1c955a2fd4e889035250a9bb95f1de2a690ddc5370d783d339a8cd3331e8943b'),
    '2026-12-26': Transfer(
        1140051738,
        '48a49462288e9a7c868269d3cae8c05248f82a464cf9cb6857122508b5622b79',
        '5e74917f1e26a82ffce56b48a7f435127cdd6bf0126b6ff114205b524a01892d',
        '5ae9cd65931751ab604c1ccc39c882fe32aeb6451e5e023c311f4f93422c6cba',
        sorted_payloads=True),
    '2026-12-29': Transfer(
        1049333019,
        'a7cbf7abc397b8e775365a786c800e507d4ba3a03d1f3d1ea632c836f474ba22',
        '8443b0d471623ceb1a522dfb26d028d4f6529ceee4d8bfdd4309db475ba668ca',
        'd13bfffeb4477eb5f5762ab9f43915ab4354c183758ba2d132947a6d8cfeb1f6',
        sorted_payloads=True),
    '2026-12-30': Transfer(
        1183977148,
        'b227a7a4d04dc9f9f8ca09140c9523aa7df066a15c590edcd618db7d6ae7b787',
        'c52d0cac25ce33b66e420cc10e17c9d1622956bafc0446520e8cd0882bcc7642',
        '9ab566b107f2c7cd8cda7dcc2bf4d65fb09d90ee33c7e544ee24adc3877a4f60',
        sorted_payloads=True),
    '2026-12-31': Transfer(
        1184120399,
        'e3e8c31452c98058cebb10f3f9d3f7b1ee0524117316064a78d01f7c0d24e3bc',
        '00e7e78e0d850e1ccfbe3864fbf29a6b643f3ab02d4db597c6b32df8c095fc5f',
        '1618d9e583bf3c190787309780628751ae74c5a52548b2e7272b4356db8919da',
        sorted_payloads=True),
}

# Keep the original date-only selections above. Each existing UTC date can
# also have a tuple of independently published transfers selected by digest.
ADDITIONAL_TRANSFERS = {
    '2026-12-30': (
        Transfer(
            1183981570,
            '9dea6e412d41b1776c151211e0724aeff57816ddf080031e2d274ba73581cb20',
            'e3300c1c19e4bc551792e6e09969a5a69dedfc68a9d2de2b48c34d5dd0689f96',
            'd3ac27084d04774b1e1227c2c6dc84dfe526a9010c1543fa6498f307839d19df',
            sorted_payloads=True),
    ),
    '2026-12-31': (
        Transfer(
            1184119526,
            '62067b6a8624dd021b52f4d93c0ac0751f13a495da81057caef6a9d4e79cc410',
            'c48b06cad770723c4371da9501b1c4c55701235f64022aa133abedbb20aee086',
            '475c9e39b02e153680dec3a871fa631369f6b8af3a23055f4fbc1884f2996450',
            sorted_payloads=True),
    ),
}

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


def table(stream, transfer):
    # The complete compressed digest pins the order and uniqueness of members.
    # Stream past preceding members without unpacking either disk.
    with tarfile.open(fileobj=stream, mode='r|gz') as archive:
        def member(name, limit):
            entry = archive.next()
            require(entry and entry.name == name and entry.isfile() and 0 < entry.size <= limit,
                    'unexpected archive member')
            return entry

        with archive.extractfile(member('SHA256SUMS', 4096)) as f:
            raw = f.read()
        require(sha(raw) == transfer.manifest, 'wrong candidate manifest')
        pins = checksums(raw)
        require(len(pins) == 14 and pins['root.ext4'] == transfer.root, 'wrong candidate')
        if transfer.sorted_payloads:
            for name in ('android-adb.service', 'android-desktop.service', 'android-file-stream.service',
                         'android-profile.json', 'android-startup.service', 'android-text-ime.apk'):
                member(name, 1 << 20)
        member('base.tar.gz', 1 << 30)
        if transfer.sorted_payloads:
            member('build-script.sh', 1 << 20)
            member('busybox', 64 << 20)
            member('data.ext4', 8 << 30)
        member('docker.asc', 64 << 10)
        member('guest-agent', 64 << 20)
        with archive.extractfile(member('packages.tsv', 1 << 20)) as f:
            raw = f.read()
        require(sha(raw) == pins['packages.tsv'], 'package table digest mismatch')
        return raw


def inventory(path, build_date=None, *, transfer_sha256=None):
    if build_date is None:
        require(transfer_sha256 is None, 'a transfer digest requires an explicit build date')
        build_date = DEFAULT_DATE
    transfer = TRANSFERS[build_date]
    if transfer_sha256 is not None:
        require(re.fullmatch(r'[0-9a-f]{64}', transfer_sha256), 'invalid transfer digest')
        candidates = (transfer, *ADDITIONAL_TRANSFERS.get(build_date, ()))
        matches = [item for item in candidates if item.digest == transfer_sha256]
        require(len(matches) == 1, 'unknown or ambiguous transfer for this date')
        transfer = matches[0]
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == transfer.size, 'wrong transfer type or size')
        digest = hashlib.sha256()
        for _ in range(0, transfer.size, 1 << 20):
            digest.update(stream.read(1 << 20))
        require(digest.hexdigest() == transfer.digest, 'unexpected transfer digest')
        stream.seek(0)
        raw = table(stream, transfer)
        require(os.fstat(fd).st_ctime_ns == before.st_ctime_ns, 'transfer changed during review')

    root = 'SPDXRef-AndroidGuest'
    common = dict(downloadLocation='NOASSERTION', filesAnalyzed=False, licenseConcluded='NOASSERTION',
                  licenseDeclared='NOASSERTION', copyrightText='NOASSERTION')
    packages = [dict(common, SPDXID=root, name='android-ubuntu-root.ext4', primaryPackagePurpose='OPERATING_SYSTEM',
                     checksums=[dict(algorithm='SHA256', checksumValue=transfer.root)],
                     sourceInfo='Recorded root disk digest from SHA256SUMS, SHA256 ' + transfer.manifest)]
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
                documentNamespace='https://spdx.org/spdxdocs/shapebox-android-' + transfer.digest,
                creationInfo=dict(created='1970-01-01T00:00:00Z', creators=['Tool: android_guest_inventory.py']),
                comment='Unsigned package records only. No disk inspection, ReDroid inventory, installation status '
                        'or package architecture. Package table SHA256 ' + sha(raw),
                documentDescribes=[root], packages=packages, relationships=relationships)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--build-date', choices=TRANSFERS, action='append',
                        help='select the original transfer for this UTC date (default 2026-12-14)')
    parser.add_argument('--transfer-sha256', action='append',
                        help='full published SHA-256 for --build-date, required for additional transfers')
    parser.add_argument('transfer', type=Path)
    args = parser.parse_args(argv)
    if args.build_date and len(args.build_date) != 1:
        parser.error('specify --build-date only once')
    if args.transfer_sha256 and (not args.build_date or len(args.transfer_sha256) != 1):
        parser.error('specify --transfer-sha256 only once and with --build-date')
    try:
        doc = inventory(args.transfer, args.build_date[0] if args.build_date else None,
                        transfer_sha256=args.transfer_sha256[0] if args.transfer_sha256 else None)
    except (OSError, EOFError, ValueError, KeyError, tarfile.TarError):
        parser.error('inconsistent or unreadable Android transfer')
    print(json.dumps(doc, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
