#!/usr/bin/env python3
"""Reproduce the two disposable builder files from separately pinned Linux stdout.

Use a trusted checkout at the reviewed revision. This compares metadata
only. The Linux coordinator must verify the actual release and bundle.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_disposable_builder as bundle  # noqa: E402
import release_n_build as build  # noqa: E402
from release_n_android import Refused, dumps, new_directory, require, sha_text, write_new  # noqa: E402


def check(rev, record_raw, record_pin, receipt_raw, receipt_pin):
    try:
        require(build.REV_RE.fullmatch(rev) and len(receipt_raw) <= 4096
                and sha_text(receipt_raw) == receipt_pin, 'invalid revision or prepare receipt')
        record = build.parse_build_stdout(record_raw, record_pin)
        require(record['rev'] == rev and record['version'] == 'v0.0.0-lab+m5.' + rev[:8]
                and record['format'] == 4 and record['product'] == build.PRODUCT
                and record['key_mode'] == build.KEY_MODE and record['signing_key'] == build.DISPOSABLE_KEY
                and record['os'] == 'linux' and record['arch'] == 'amd64'
                and 'mac_shapebox_sha256' not in record
                and build.SHA_RE.fullmatch(record['linux_amd64_shapebox_sha256'])
                and build.SHA_RE.fullmatch(record['hashes']['archive']), 'wrong release profile')
        identity = json.loads(receipt_raw)['smbios_uuid']
        require(isinstance(identity, str), 'invalid guest identity')
        script, plan = bundle.render(record, record_pin, identity)
        receipt = dict(build_host=bundle.HOST, smbios_uuid=identity, plan_sha256=sha_text(plan.encode()),
                       builder_sha256=sha_text(script.encode()), qualified=False)
        require(dumps(receipt).encode() == receipt_raw, 'prepare receipt differs from reproduced plan')
        return script.encode(), plan.encode()
    except (build.Refused, KeyError, TypeError, ValueError, RecursionError, AttributeError) as exc:
        raise Refused('invalid handoff records') from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rev', required=True)
    for name in ('record', 'receipt'):
        parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        script, plan = check(args.rev, bundle.read_private(args.record, build.migrations.MAX_REPORT_BYTES),
                             args.record_sha256, bundle.read_private(args.receipt, 4096), args.receipt_sha256)
        directory = new_directory(args.out)
        write_new(directory / bundle.SCRIPT, script.decode())
        write_new(directory / 'plan.json', plan.decode())
    except (Refused, OSError) as exc:
        print(json.dumps({'refused': str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(dict(rev=args.rev, builder_sha256=sha_text(script), plan_sha256=sha_text(plan),
                          scope='metadata-only', qualified=False), sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
