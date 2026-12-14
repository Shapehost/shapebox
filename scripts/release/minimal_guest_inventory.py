"""Reconcile two reviewed minimal verifier outputs and optional retained package records."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_inventory import BASE, SNAPSHOT, checksums, decode, packages, read, require, sha
from guest_spdx import document


PROFILE = dict(version=1, source_date_epoch=1794355200, root_bytes=2 << 30, data_bytes=1 << 30,
               snapshot_url=SNAPSHOT, qualified=False, reproducibility_verified=False,
               base_url='https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz',
               network_rebind_profile=dict(version=1, capability='network-rebind-v1', interface='eth0',
                                           dns='1.1.1.1', ipv6_disabled=True, initial_rebind_sequence=0))
DISKS = ('root.ext4', 'data.ext4')
FILES = ('packages.tsv', 'requested-package-pins.txt', 'apt-inputs.sha256')
# The fixed inputs checked by minimal-verify.sh. The guest agent varies by release.
FIXED = {
    'build-script.sh': '572104edc6c9ae25b337f4fa829d46c31a25e901f0f796b6ff98731402daf250',
    'normalize-linux-ext4.py': 'a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1',
    'busybox': 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14',
}
SHARED = DISKS + FILES + ('base.tar.gz', 'guest-agent', 'network-tool-versions.txt', *FIXED)
# Normalization reports and formatter metadata can differ across identical disk builds.
INPUTS = {*FIXED, 'guest-agent', 'network-tool-versions.txt', 'packages.tsv', 'requested-package-pins.txt',
          'root.ext4.normalization.json', 'data.ext4.normalization.json', 'build-inputs.sha256',
          'mke2fs-version.txt', 'mke2fs-ldd.txt', 'mke2fs-libraries.json', 'mke2fs-libraries.sha256',
          'mke2fs-host-packages.tsv'}
SUMS = INPUTS | {*DISKS, 'base.tar.gz', 'ubuntu-SHA256SUMS', 'ubuntu-SHA256SUMS.gpg', 'apt-inputs.sha256'}
CHECKS = ('builder_exit_0 root_0700 no_builder_unit_or_mount sha256sums_all sums_network_tools_row '
          'sums_agent_row builder_inputs_pinned manifest_inputs_pinned no_cache image_sizes embedded_agent '
          'manifest rebind_unit rebind_profile file_stream_enabled no_preview_unit').split()
TOOLS = 'bash systemd-run systemctl sha256sum mkfifo date sleep sync mv rm mkdir cat busybox'.split()


def network_keys():
    # The historical guest paths are manifest keys, never local file names.
    # Read the fixed builder's declaration without executing its shell or Python.
    raw = read(Path(__file__).resolve().parents[1] / 'lab/build-linux-rootfs.sh')
    require(sha(raw) == FIXED['build-script.sh'], 'unexpected minimal builder source')
    declarations = re.findall(r"^    for name in \((.*)\):\n        hashes\['network-profile:'\+name\]",
                              raw.decode('utf-8'), re.M)
    require(len(declarations) == 1, 'missing network profile declaration')
    keys = {'network-profile:' + name for name in re.findall(r"'(etc/[A-Za-z0-9./-]+)'", declarations[0])}
    require(len(keys) == 4, 'incomplete network profile declaration')
    return keys


def verifier(raw, expected):
    require(sha(raw) == expected, 'verifier digest mismatch')
    prefix = ['check_ok ' + key for key in CHECKS]
    prefix.extend('check_ok guest_tool:/usr/bin/' + name for name in TOOLS)
    prefix.extend(['check_ok base_signature', 'snapshot_inrelease_files=3', 'check_ok snapshot_suites_3',
                   'check_ok snapshot_signatures', '== pins for the G3 pin PR'])
    lines = raw.decode('ascii').split('\n')
    require(lines[:-8] == prefix and lines[-3:] == [json.dumps(PROFILE, sort_keys=True), 'CANDIDATE_OK', ''],
            'incomplete or unexpected minimal verifier record')
    pins = checksums(('\n'.join(lines[-8:-3]) + '\n').encode())
    require(tuple(pins) == DISKS + ('build-manifest.json', 'SHA256SUMS', 'build.log'), 'unexpected pins')
    return pins


def retained(path, pins):
    require(path.is_dir() and not path.is_symlink(), 'invalid record directory')

    def checked(name, digests):
        raw = read(path / name, 8 << 20)
        require(sha(raw) == digests[name], 'retained digest mismatch')
        return raw

    sums = checksums(checked('SHA256SUMS', pins))
    manifest = decode(checked('build-manifest.json', pins))
    require(isinstance(manifest, dict) and isinstance(manifest.get('inputs'), dict), 'invalid manifest')
    inputs = manifest.pop('inputs')
    require(json.dumps(manifest, sort_keys=True) == json.dumps(PROFILE, sort_keys=True), 'unexpected profile')
    network = network_keys()
    require(sums.keys() == SUMS and inputs.keys() == INPUTS | network, 'unexpected builder file set')
    require(sums['base.tar.gz'] == BASE and all(sums[key] == pins[key] for key in DISKS), 'image mismatch')
    require(all(sums[key] == value for key, value in FIXED.items()), 'wrong builder inputs')
    require(all(inputs[key] == sums[key] for key in INPUTS), 'builder inputs disagree')
    require(all(re.fullmatch('[a-f0-9]{64}', inputs[key]) for key in network), 'invalid network digest')
    table, requested, apt = (checked(key, sums) for key in FILES)
    shared = {key: sums[key] for key in SHARED}
    shared.update({key: inputs[key] for key in network})
    return shared, packages(table, requested, apt)


def compare(first, second, records=None):
    a, b = [verifier(read(path), pin) for path, pin in (first, second)]
    require(all(a[key] == b[key] for key in DISKS), 'different disk hashes')
    require(all(a[key] != b[key] for key in ('build.log', 'build-manifest.json', 'SHA256SUMS')),
            'expected distinct build records')
    result = dict(verifier_sha256=[first[1], second[1]], builds=[a, b], disk_bytes_verified=False,
                  package_records_checked=False, signed=False)
    if records is not None:
        left, right = records
        shared, rows = retained(left, a)
        require((shared, rows) == retained(right, b), 'package inputs differ')
        result.update(package_records_checked=True, shared=shared, packages=rows)
    return result


def spdx(result):
    require(result['package_records_checked'], 'SPDX requires retained package records')
    namespace = sha(json.dumps(result, sort_keys=True, separators=(',', ':')).encode())
    installed = {row['name']: row for row in result['packages']}
    return document('minimal', result['shared'], installed, namespace)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--pins', nargs=2, required=True)
    parser.add_argument('--records', nargs=2, type=Path)
    parser.add_argument('--spdx', action='store_true', help='emit unsigned SPDX 2.3 (requires --records)')
    args = parser.parse_args()
    if args.spdx and not args.records:
        parser.error('--spdx requires --records')
    try:
        result = compare((args.first, args.pins[0]), (args.second, args.pins[1]), args.records)
        if args.spdx:
            result = spdx(result)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        parser.error('unreadable or inconsistent minimal guest records')
    print(json.dumps(result, sort_keys=True, indent=2))
