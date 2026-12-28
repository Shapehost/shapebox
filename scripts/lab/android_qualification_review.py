#!/usr/bin/env python3
"""Compare one private CP qualification capture with a full format 4 Android replay."""
import argparse
import hashlib
import re
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_lab02_install_v4 as v4
from release_n_build import Refused, require, SHA_RE


def review(args, runner):
    for pin in (args.approval_sha256, args.replay_sha256, args.capture_sha256, args.receipt_verifier_sha256):
        require(SHA_RE.fullmatch(pin), 'missing pin')
    require(0 < args.start_us < args.end_us <= 253402300799999999, 'invalid capture window')
    verifier = args.receipt_verifier
    require(verifier.is_absolute() and not verifier.resolve().is_relative_to(args.fixture.resolve()),
            'verifier inside fixture')
    st = verifier.lstat()
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid()
            and st.st_nlink == 1 and v4.build.sha_file(verifier) == args.receipt_verifier_sha256,
            'unsafe or changed verifier')
    capture = v4.document(args.capture, args.capture_sha256)
    require(isinstance(capture, dict) and isinstance(capture.get('receipt_sha256'), str)
            and SHA_RE.fullmatch(capture['receipt_sha256']), 'invalid capture')
    approval = v4.document(args.fixture / 'approval.json', args.approval_sha256)
    plan = v4.review(args, runner)
    require('android' in plan and plan['restore'] and 'service_plan' in plan and 'preflight' in plan
            and plan['review_sha256'] == args.replay_sha256, 'complete Android replay required')
    # Replay verified this file against the projected Android profile. Read
    # the pinned copy again to retain the optional qualification retry flag.
    profile = v4.document(args.fixture / 'smoke-profile.json', plan['service_inputs']['smoke_profile_sha256'])
    # Go marshals the typed bool with omitempty, even for an explicit false.
    if profile.get('qualification_allow_probe_retry') is False:
        del profile['qualification_allow_probe_retry']
    snapshot = v4.document(args.fixture / 'preflight-snapshot.json', plan['preflight']['snapshot_sha256'])
    services = v4.document(args.fixture / 'services.json', plan['service_inputs']['services_sha256'])
    target = approval['target']
    artifacts = {name: item['sha256'] for name, item in plan['artifacts'].items()}
    artifacts.update(architecture='amd64', helper=plan['node']['artifact']['sha256'])
    expected = dict(node=plan['node']['expected_node_id'], machine=target['machine_id_hash'],
                    host_kernel_release=snapshot['kernel'], boot=target['boot_id'], filesystem=target['filesystem_uuid'],
                    device=target['data_device'], artifacts=artifacts, profile=profile)
    # generatedHelperConfig emits the resource policy only for opted-in
    # installations. Take the approved limits from the replay, never the node.
    if services.get('resource_envelope') is True:
        runtime = services['runtime']
        expected['resources'] = dict(policy=services['resource_policy'], fleet=runtime['capacity'],
                                     qualification_reserve=runtime['qualification_reserve'],
                                     host_total_bytes=snapshot['memory_total_bytes'])
    expected.update({'from': args.start_us, 'until': args.end_us})
    # v4.document refuses duplicate keys, including within the JSONB receipt.
    payload = json.dumps(dict(expected=expected, capture=capture), ensure_ascii=False,
                         allow_nan=False, sort_keys=True, separators=(',', ':')).encode()
    result = subprocess.run([verifier], input=payload, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env={}, timeout=15)
    require(result.returncode == 0 and result.stdout == (capture['receipt_sha256'] + '\n').encode(),
            'receipt mismatch')
    node, generation = capture.get('node'), capture.get('generation')
    require(isinstance(node, str) and node == expected['node'] and re.fullmatch('[0-9a-f]{32}', node)
            and isinstance(generation, str) and SHA_RE.fullmatch(generation), 'invalid qualification target')
    target_sha256 = hashlib.sha256(f'android-target-v1\n{node}\n{generation}\n'.encode('ascii')).hexdigest()
    return dict(target_sha256=target_sha256, scope='offline-android-qualification-comparison', applicable=False,
                review_sha256=plan['review_sha256'], capture_sha256=args.capture_sha256,
                receipt_sha256=capture['receipt_sha256'], initrd_sha256=artifacts['initrd'])


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('fixture', 'plan-verifier', 'capture', 'receipt-verifier'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('approval-sha256', 'replay-sha256', 'tools', 'capture-sha256', 'receipt-verifier-sha256'):
        parser.add_argument('--' + name, required=True)
    for name in ('start-us', 'end-us'):
        parser.add_argument('--' + name, type=int, required=True)
    parser.add_argument('--openssl', help='absolute trusted OpenSSL executable for the selected host')
    parser.add_argument('--linux-go', help='absolute Go path selecting the Linux AMD64 B.1 verifier')
    v4.archive_options(parser)
    args = parser.parse_args(argv)
    try:
        result = review(args, runner or v4.build.Runner())
    except (Refused, OSError, subprocess.TimeoutExpired, ValueError, RecursionError, OverflowError, tarfile.TarError):
        print('Android qualification review refused', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
