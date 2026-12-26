#!/usr/bin/env python3
"""Prepare or recheck one offline B.3a build plan. Never contact or create a VM."""
import argparse
import json
from pathlib import Path
import stat
import sys
import uuid

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import lab_identity  # noqa: E402
import release_n_android as release  # noqa: E402
from release_n_android import require, sha_text  # noqa: E402

HOST = 'shapebox-android-builder'
SOURCE = LAB.parents[1] / release.BUILDER
SCRIPT = 'build-android-disposable.sh'
STAGE = '/root/android-build/'
GUEST = STAGE + 'guest-agent'
ARCHIVE = STAGE + 'redroid14.tar'
IME = STAGE + 'android-text-ime.apk'


def builder(identity):
    guest = uuid.UUID(identity)
    require(guest.version == 4 and str(guest) == identity and identity not in lab_identity.LABS.values()
            and HOST not in lab_identity.LABS, 'invalid disposable guest identity')
    source = SOURCE.read_bytes()
    require(sha_text(source) == release.BUILDER_SHA, 'unexpected upstream builder')
    # Replace the entire successful case arm. Neither original lab may run this copy.
    original = '  ' + '|'.join(host + ':' + lab_identity.LABS[host] for host in release.BUILD_HOSTS) + ') ;;\n'
    replacement = f'''  {HOST}:{identity})
    [[ $(systemd-detect-virt --vm) == kvm ]] || exit 1
    [[ ${{1:-}} == --persistent-android || ${{1:-}} == --worker ]] || exit 1
    ;;
'''
    require(source.count(original.encode()) == 1, 'unexpected upstream identity guard')
    return source.replace(original.encode(), replacement.encode()).decode()


def render(record, pin, identity):
    script = builder(identity)
    version, agent, helper = release.agent_pins(record)
    inputs = {STAGE + SCRIPT: sha_text(script.encode()), release.KERNEL_PATH: release.KERNEL_SHA,
              GUEST: agent, ARCHIVE: release.ARCHIVE_SHA, IME: release.TEXT_IME_SHA,
              '/usr/bin/busybox': release.BUSYBOX_SHA}
    commands = ['set -euo pipefail', 'unset ANDROID_IMAGE_DIR', 'export PATH=/usr/sbin:/usr/bin',
                'python3 -IB scripts/lab/android_disposable_admit.py '
                '--plan-sha256 "${PLAN_SHA256:?supply the independently retained plan digest}"',
                f'test "$(hostname)" = {HOST}',
                f'test "$(cat /sys/class/dmi/id/product_uuid)" = {identity}',
                'test "$(systemd-detect-virt --vm)" = kvm']
    commands += [f"echo '{digest}  {path}' | sha256sum --strict -c -" for path, digest in inputs.items()]
    commands.append(f'/bin/bash {STAGE}{SCRIPT} --persistent-android {GUEST} {ARCHIVE} {release.ARCHIVE_SHA} '
                    f'{IME} {release.TEXT_IME_SHA}')
    plan = dict(scope='B.3a disposable candidate build only', qualified=False,
                build_host=HOST, smbios_uuid=identity, upstream_builder_sha256=release.BUILDER_SHA,
                release=dict(format=4, rev=record['rev'], version=version, record_sha256=pin,
                             archive_sha256=record['hashes']['archive'], node_agent_sha256=helper),
                inputs=inputs, build_commands=commands,
                candidate_check='python3 -IB scripts/lab/release_n_android.py candidate-verify '
                                '--image-dir "${ANDROID_IMAGE_DIR:?set the new candidate directory}" '
                                f'--guest-agent-sha256 {agent}')
    return script, release.dumps(plan)


def read_private(path, maximum):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077
            and info.st_size <= maximum, 'unexpected bundle file: ' + path.name)
    return path.read_bytes()


def check(directory, record, pin, digest):
    mode = directory.lstat().st_mode
    require(stat.S_ISDIR(mode) and not mode & 0o077 and {p.name for p in directory.iterdir()} == {SCRIPT, 'plan.json'},
            'expected a private builder and plan directory')
    raw = read_private(directory / 'plan.json', 16384)
    require(sha_text(raw) == digest, 'plan differs from independently retained digest')
    plan = json.loads(raw)
    require(isinstance(plan, dict) and isinstance(plan.get('smbios_uuid'), str), 'missing guest identity')
    script, expected = render(record, pin, plan['smbios_uuid'])
    require(raw == expected.encode(), 'plan differs from reviewed inputs')
    require(read_private(directory / SCRIPT, len(script.encode())) == script.encode(), 'generated builder differs')
    return dict(build_host=HOST, smbios_uuid=plan['smbios_uuid'], plan_sha256=digest,
                builder_sha256=sha_text(script.encode()), qualified=False)


def check_candidate_manifest(path, digest, builder_sha256, agent_sha256):
    """Compare a retained candidate-verify manifest with the verified plan, without opening images."""
    import android_persistent_acceptance as candidate

    require(path.is_absolute(), 'use an absolute candidate manifest path')
    raw = read_private(path, 4096)
    require(sha_text(raw) == digest, 'candidate manifest differs from candidate-verify pin')
    try:
        rows = candidate.validate_manifest(raw)
    except (RuntimeError, ValueError) as error:
        raise release.Refused('invalid candidate manifest') from error
    require(rows.get('busybox') == release.BUSYBOX_SHA and rows['android-text-ime.apk'] == release.TEXT_IME_SHA,
            'candidate managed inputs differ')
    require(rows['guest-agent'] == agent_sha256, 'candidate guest agent differs from release')
    require(rows['build-script.sh'] == builder_sha256, 'candidate builder differs from disposable plan')
    return rows, raw


def compare_receipt(path, name, agent, rows, manifest):
    """Reconstruct exact candidate-verify stdout from reviewed metadata only."""
    require(path.is_absolute(), 'use an absolute candidate receipt path')
    require(release.CANDIDATE_RE.fullmatch(name), 'invalid candidate name')
    expected = release.candidate_verify(Path(release.IMAGE_BASE) / name, agent,
                                        validator=lambda *_: (rows, manifest))
    raw = read_private(path, 4096)
    require(raw == release.dumps(expected).encode(), 'candidate receipt differs from reviewed inputs')
    return sha_text(raw)


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=('prepare', 'verify'))
    for name in ('rev', 'day', 'tools', 'record-sha256', 'directory'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--openssl')
    parser.add_argument('--linux-go', help='absolute Go path selecting the Linux AMD64 B.1 verifier')
    parser.add_argument('--plan-sha256', help='required for verify only, from separate prepare stdout')
    parser.add_argument('--candidate-manifest', help='verify only: private copy of candidate SHA256SUMS')
    parser.add_argument('--candidate-manifest-sha256', help='pins.SHA256SUMS from the separate candidate-verify output')
    parser.add_argument('--candidate-receipt', help='private unmodified candidate-verify stdout')
    parser.add_argument('--candidate-name', help='directory basename recorded independently at build completion')
    args = parser.parse_args(argv)
    try:
        directory = Path(args.directory)
        require(directory.is_absolute(), 'use an absolute bundle directory')
        digest = args.plan_sha256
        if args.action == 'verify':
            require(release.SHA.fullmatch(digest or ''), 'verification requires the original plan digest')
        else:
            require(digest is None, 'prepare generates a new plan')
        if args.candidate_manifest is not None or args.candidate_manifest_sha256 is not None:
            require(args.action == 'verify' and args.candidate_manifest and release.SHA.fullmatch(args.candidate_manifest_sha256 or ''),
                    'candidate comparison requires verify, the manifest and its candidate-verify pin')
        if args.candidate_receipt is not None or args.candidate_name is not None:
            require(args.candidate_receipt and args.candidate_name and args.candidate_manifest,
                    'receipt comparison requires both receipt and name with the pinned manifest')
        _, record = release.checked_release(args.rev, args.day, args.tools, 'disposable-lab',
                                            args.record_sha256, args.openssl, runner, linux_go=args.linux_go)
        if args.action == 'prepare':
            script, plan = render(record, args.record_sha256, str(uuid.uuid4()))
            release.new_directory(directory)
            release.write_new(directory / SCRIPT, script)
            release.write_new(directory / 'plan.json', plan)
            digest = sha_text(plan.encode())
        receipt = check(directory, record, args.record_sha256, digest)
        if args.candidate_manifest:
            _, agent, _ = release.agent_pins(record)
            rows, raw = check_candidate_manifest(Path(args.candidate_manifest), args.candidate_manifest_sha256,
                                                 receipt['builder_sha256'], agent)
            if args.candidate_receipt:
                receipt['candidate_receipt_sha256'] = compare_receipt(
                    Path(args.candidate_receipt), args.candidate_name, agent, rows, raw)
            receipt['candidate_manifest_sha256'] = args.candidate_manifest_sha256
    except (release.Refused, OSError, ValueError) as error:
        print(json.dumps({'refused': str(error)}), file=sys.stderr)
        return 2
    print(release.dumps(receipt), end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
