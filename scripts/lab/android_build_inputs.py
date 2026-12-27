#!/usr/bin/env python3
"""Offline inventory for B.3a and the two-cycle launcher probe.

Run python3 -IB scripts/lab/android_build_inputs.py --help. Each omitted input
is reported, so partial inventories work before allocating a host. Add
--sample-dir to check the historical November build-a APKs only. Exit 0 means
only that all file hashes matched. Supply a trusted B.1 build directory. This
does not authenticate its receipt, admit a host, check builder downloads,
validate a candidate or run acceptance. No input is executed or unpacked.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lab'))
import release_n_android as android  # noqa: E402
from release_n_build import sha_file  # noqa: E402

RECEIPT = ROOT / 'docs/reports/evidence/android-acceptance-feb90b5/acceptance-receipt.json'


SAMPLE_SET = ROOT / 'docs/reports/evidence/android-sample-apks-2026-11-30/sample-set.json'
SAMPLES = ('kotlin-durable', 'jni-durable', 'arm-only')


def check(path, expected):
    if path is None:
        return 'not_provided'
    if not isinstance(expected, str) or not android.SHA.fullmatch(expected):
        return 'invalid_pin'
    try:
        if path.is_symlink() or not path.is_file():
            return 'missing_or_not_regular'
        return 'matched' if sha_file(path) == expected else 'hash_mismatch'
    except OSError:
        return 'unreadable'


def sample_apks(directory):
    """Use only the reviewed checkout's pins. Local build receipts are not pins."""
    try:
        index = android.read_json(SAMPLE_SET)
        apks = index['apks']
        if (index['kind'] != 'android-sample-apk-set' or type(index['version']) is not int or index['version'] != 1
                or not isinstance(apks, dict) or set(apks) != set(SAMPLES)):
            raise ValueError('unexpected sample set')
        pins = {name: apks[name]['apk_sha256'] for name in SAMPLES}
    except (android.Refused, OSError, KeyError, TypeError, ValueError, RecursionError):
        return {'sample_set': 'invalid_pin'}
    return {'sample_' + name: check(directory / (name + '.apk'), pins[name]) for name in SAMPLES}


def guest_agent(directory, binary):
    if directory is None:
        return 'missing_release_record'
    try:
        version, expected, helper = android.release_guest_agent(directory)
        if not version.strip() or not android.SHA.fullmatch(helper) or not android.SHA.fullmatch(expected):
            return 'invalid_release_record'
        if binary is not None:
            return check(binary, expected)
        record = android.read_json(directory / 'release-n-build.json')
        name = record['archive_name']
        if not isinstance(name, str) or Path(name).name != name or not name.endswith('.tar.gz'):
            return 'invalid_release_record'
        archive = directory / 'build-a' / name
        status = check(archive, record['hashes']['archive'])
        if status != 'matched':
            return 'archive_' + status
    except (android.Refused, OSError, KeyError, TypeError, ValueError, RecursionError):
        return 'invalid_release_record'

    try:
        digest = hashlib.sha256()
        seen = False
        with tarfile.open(archive, 'r|gz') as package:
            for member in package:
                if member.name != 'bin/guest-agent':
                    continue
                if seen or not member.isfile():
                    return 'invalid_guest_member'
                seen = True
                with package.extractfile(member) as stream:
                    for block in iter(lambda: stream.read(1 << 20), b''):
                        digest.update(block)
        if not seen:
            return 'missing_guest_member'
        return 'matched' if digest.hexdigest() == expected else 'hash_mismatch'
    except (OSError, EOFError, tarfile.TarError, TypeError, ValueError):
        return 'invalid_archive'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release-dir', type=Path, help='trusted B.1 directory with release-n-build.json')
    parser.add_argument('--guest-agent', type=Path, help='standalone binary instead of the build-a archive member')
    parser.add_argument('--sample-dir', type=Path, help='check historical November build-a APKs only')
    for flag in ('kernel', 'archive', 'text-ime', 'busybox', 'probe'):
        parser.add_argument('--' + flag, type=Path, help='ReDroid Docker archive' if flag == 'archive' else None)
    args = parser.parse_args(argv)
    try:
        probe = android.read_json(RECEIPT)['files']['acceptance-inputs/android-api-probe.apk']
    except (android.Refused, OSError, KeyError, TypeError, ValueError, RecursionError):
        probe = None
    results = {
        'builder': check(ROOT / android.BUILDER, android.BUILDER_SHA),
        'kernel': check(args.kernel, android.KERNEL_SHA),
        'archive': check(args.archive, android.ARCHIVE_SHA),
        'text_ime': check(args.text_ime, android.TEXT_IME_SHA),
        'busybox': check(args.busybox, android.BUSYBOX_SHA),
        'probe': check(args.probe, probe),
        'guest_agent': guest_agent(args.release_dir, args.guest_agent),
    }
    if args.sample_dir is not None:
        results.update(sample_apks(args.sample_dir))
    complete = all(value == 'matched' for value in results.values())
    print(json.dumps({'scope': 'offline_input_hashes_only', 'all_matched': complete, 'inputs': results}, sort_keys=True))
    return 0 if complete else 1


if __name__ == '__main__':
    sys.exit(main())
