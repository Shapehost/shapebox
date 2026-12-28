#!/usr/bin/env python3
"""Compare a private DR identity observation with a disposable format-4 build.

Use Python 3.12 -I -B and the trusted checkout, protected TOOLS, independent
record digest and trusted OpenSSL from release-n-format4.md. Supply an absolute
private directory containing only identity.json. Keep both trees quiescent.
Never executes installed programs or grants permission to run a restore.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import r8_sweep_review as sweep  # noqa: E402
import release_n_build as build  # noqa: E402
import release_n_lab02_install_v4 as installer  # noqa: E402
import release_n_stage as stage  # noqa: E402


def review(cfg, pin, directory, runner):
    with stage.private_directory(directory, os.geteuid()) as fd:
        build.require(os.listdir(fd) == ['identity.json'], 'unexpected observation inventory')
        raw = sweep.read(fd, 'identity.json', 4096)
    observed = json.loads(raw.decode('utf-8'), object_pairs_hook=installer.unique)
    installer.fields(observed, {'release_sha256'}, 'DR identity')
    installer.private(cfg.release, directory=True)
    record = build.check_release(cfg, runner, pin)
    # Derive paths from the current installer. Never follow observed paths.
    base = Path(installer.CLI).parent
    expected = {str(base / name): record['manifest_files']['bin/' + name]
                for name in ('control-plane', 'control-plane-recovery', 'shapebox')}
    build.require(observed['release_sha256'] == expected, 'DR release differs')
    return dict(scope='offline-format4-dr-identity', applicable=False,
                rev=record['rev'], version=record['version'], record_sha256=pin,
                manifest_sha256=record['hashes']['manifest'],
                observation_sha256=hashlib.sha256(raw).hexdigest(),
                release_sha256=expected)


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('tools', 'rev', 'day', 'record-sha256', 'observation-dir'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--openssl', help='absolute trusted OpenSSL executable for the selected host')
    parser.add_argument('--linux-go', help='absolute Go path selecting the Linux AMD64 B.1 verifier')
    args = parser.parse_args(argv)
    try:
        cfg = build.Config(LAB.parents[1], args.rev, args.day, args.tools, build.KEY_MODE,
                           openssl=args.openssl, linux_go=args.linux_go)
        out = review(cfg, args.record_sha256, args.observation_dir, runner or build.Runner())
    except (build.Refused, stage.Refused, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.TimeoutExpired):
        print(json.dumps({'refused': 'offline DR release identity check failed'}), file=sys.stderr)
        return 2
    sys.stdout.write(build.record_text(out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
