#!/usr/bin/env python3
"""Compare offline Android build outputs to M0 evidence and release-N pins.

Use --kernel-dir and/or --redroid-dir for the respective producer directories.
Use --pins-only for a repository consistency check. No inputs are executed or extracted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_android as release  # noqa: E402
from release_n_build import sha_file  # noqa: E402

RECEIPT = LAB.parents[1] / 'docs/reports/evidence/m0-android/candidate-inputs.json'


def sums(text, expected):
    rows = {}
    for line in text.splitlines():
        digest, _, name = line.partition('  ')
        if name not in expected or name in rows or not release.SHA.fullmatch(digest):
            raise ValueError('invalid checksum row')
        rows[name] = digest
    if set(rows) != set(expected):
        raise ValueError('missing checksum row')
    return rows


def pins():
    record = release.read_json(RECEIPT)
    kernel = sums(record['kernel_sha256sums'], ('base.config', 'final.config', 'output/vmlinux', 'build-script.sh'))
    redroid = sums(record['acquisition_sha256sums'], ('registry-manifest.json', 'redroid14.tar', 'acquire-script.sh'))
    metadata = record['kernel']
    image = record['image_acquisition']
    if (kernel['output/vmlinux'] != release.KERNEL_SHA or redroid['redroid14.tar'] != release.ARCHIVE_SHA
            or metadata['config_sha256'] != kernel['base.config']
            or image['registry_manifest_digest'] != 'sha256:' + redroid['registry-manifest.json']
            or image['archive'] != 'redroid14.tar' or image['platform'] != 'linux/amd64'):
        raise ValueError('inconsistent reference pins')

    for script, expected in (
            ('build-android-kernel.sh', {'commit': metadata['source_commit'], 'tag': metadata['source_tag'],
                                         'config_sha': metadata['config_sha256']}),
            ('acquire-redroid.sh', {'manifest_digest': image['registry_manifest_digest'],
                                    'config_digest': image['expected_loaded_image_id']})):
        source = (LAB / script).read_text(encoding='utf-8')
        for key, value in expected.items():
            if re.findall('^' + key + '=(.*)$', source, re.MULTILINE) != [value]:
                raise ValueError('producer pin drift')

    builder = (LAB / 'build-android-rootfs.sh').read_text(encoding='utf-8')
    marker = """cat > "$root/etc/agents-cloud/android-profile.json" <<'JSON'"""
    profiles = re.findall(r'^[ \t]*' + re.escape(marker) + r'\n(.*?)^JSON$', builder, re.MULTILINE | re.DOTALL)
    if len(profiles) != 1 or json.loads(profiles[0])['image_id'] != image['expected_loaded_image_id']:
        raise ValueError('rootfs image ID drift')

    # The producer scripts have changed since M0. Compare the output bytes
    # independently and accept only the recorded or current producer copy.
    kernel['source-commit.txt'] = hashlib.sha256((metadata['source_commit'] + '\n').encode()).hexdigest()
    kernel['compiler.txt'] = hashlib.sha256(record['kernel_compiler'].encode()).hexdigest()
    return {'kernel': kernel, 'redroid': redroid}


def verify(directory, expected, script, current):
    if directory.is_symlink() or not directory.is_dir():
        return {'directory': 'missing_or_not_directory'}
    results = {}
    for name, digest in expected.items():
        path = directory / name
        try:
            if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
                results[name] = 'missing_or_not_regular'
                continue
            actual = sha_file(path)
            if name == script and actual == sha_file(LAB / current):
                results[name] = 'current'
            elif actual == digest:
                results[name] = 'recorded'
            else:
                results[name] = 'hash_mismatch'
        except OSError:
            results[name] = 'unreadable'
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-dir', type=Path)
    parser.add_argument('--redroid-dir', type=Path)
    parser.add_argument('--pins-only', action='store_true')
    args = parser.parse_args(argv)
    if args.pins_only == (args.kernel_dir is not None or args.redroid_dir is not None):
        parser.error('choose --pins-only or supply one or both producer directories')
    try:
        expected = pins()
    except (release.Refused, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print(json.dumps({'repository_pins': 'invalid_or_inconsistent'}))
        return 1
    outputs = {}
    if args.kernel_dir is not None:
        outputs['kernel'] = verify(args.kernel_dir, expected['kernel'], 'build-script.sh', 'build-android-kernel.sh')
    if args.redroid_dir is not None:
        outputs['redroid'] = verify(args.redroid_dir, expected['redroid'], 'acquire-script.sh', 'acquire-redroid.sh')
    print(json.dumps({'repository_pins': 'consistent', 'checked_outputs': outputs}, sort_keys=True))
    return int(any(status not in ('recorded', 'current') for rows in outputs.values() for status in rows.values()))


if __name__ == '__main__':
    sys.exit(main())
