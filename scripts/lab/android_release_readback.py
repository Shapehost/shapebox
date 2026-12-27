#!/usr/bin/env python3
"""Read the installed guest agent from an offline disk against an independent format 4 replay."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_agent_readback as disk
import release_n_lab02_install_v4 as v4
from release_n_build import Refused, REV_RE, SHA_RE, require


def review(args, runner):
    require(REV_RE.fullmatch(args.rev) and SHA_RE.fullmatch(args.approval_sha256)
            and SHA_RE.fullmatch(args.replay_sha256), 'missing review pins')
    approval = v4.document(args.fixture / 'approval.json', args.approval_sha256)
    require(isinstance(approval, dict) and approval.get('rev') == args.rev, 'unexpected release revision')
    plan = v4.review(args, runner)
    require(plan['rev'] == args.rev and plan['review_sha256'] == args.replay_sha256
            and plan['applicable'] is False and plan['restore'] is True
            and all(plan.get(k) for k in ('android', 'preflight', 'service_plan', 'service_inputs')),
            'full Android service review required')
    root = plan['artifacts']['rootfs']['sha256']
    agent = plan['guest_agent_sha256']
    result = disk.readback(args.root, root, agent)
    require(result == dict(root_sha256=root, guest_agent_sha256=agent, qualified=False)
            and result['qualified'] is False, 'unexpected disk observation')
    return dict(result, version=1, rev=args.rev, review_sha256=args.replay_sha256,
                cycles=plan['android']['cycles'], data_disk_sha256=plan['artifacts']['data_disk']['sha256'],
                control_plane_sha256=plan['control_plane']['binaries']['/opt/shapebox/bin/control-plane'])


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused('invalid arguments')


def main(argv=None, runner=None):
    parser = PrivateParser(description=__doc__, allow_abbrev=False)
    for name in ('fixture', 'plan-verifier', 'root'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('rev', 'tools', 'approval-sha256', 'replay-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--openssl')
    parser.add_argument('--linux-go', required=True)
    v4.archive_options(parser)
    try:
        args = parser.parse_args(argv)
        result = review(args, runner or v4.build.Runner())
    except (Refused, OSError, subprocess.TimeoutExpired, ValueError, RecursionError, OverflowError, tarfile.TarError):
        print('Android release readback refused', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
