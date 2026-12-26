#!/usr/bin/env python3
"""Read-only, guest-local B.3a preflight. Never run any staged file or create an image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_disposable_builder as bundle  # noqa: E402
from release_n_android import Refused, require, sha_text  # noqa: E402

STAGE = Path(bundle.STAGE)
DATA = Path(bundle.release.IMAGE_BASE).parent
PLAN = STAGE / 'plan.json'
GIB = 1 << 30
TOOLS = ('systemd-run curl sha256sum tar mount umount chroot mkfs.ext4 python3 readelf gpgv '
         'findmnt systemd-detect-virt').split()
SYSTEM_PATH = '/usr/sbin:/usr/bin'


def directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            'unprotected directory: ' + str(path))


def protected(path, limit, *, metadata=False):
    for parent in reversed(path.parents):
        directory(parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o6022 and 0 < info.st_size <= limit, 'unsafe staged input: ' + str(path))
        if path == Path('/usr/bin/busybox'):
            require(info.st_mode & stat.S_IXUSR, 'BusyBox must be executable')
        if metadata:
            result = stream.read(limit + 1)
        else:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1 << 20), b''):
                digest.update(chunk)
            result = digest.hexdigest()
        after = path.lstat()
        require(os.path.samestat(info, after) and info.st_ctime_ns == after.st_ctime_ns
                and info.st_size == after.st_size == stream.tell(), 'staged input changed')
    return result


def reviewed(raw, pin):
    require(sha_text(raw) == pin, 'plan differs from reviewed digest')
    # The coordinator authenticates B.1. Reconstruct the exact expected plan on
    # guest using its independently pinned bytes, never execute its contents.
    plan = json.loads(raw)
    release = plan['release']
    record = dict(rev=release['rev'], version=release['version'], hashes=dict(archive=release['archive_sha256']),
                  manifest_files={'bin/guest-agent': plan['inputs'][bundle.GUEST],
                                  'bin/node-agent': release['node_agent_sha256']})
    _, expected = bundle.render(record, release['record_sha256'], plan['smbios_uuid'])
    require(expected.encode() == raw, 'unexpected plan or builder')
    return plan


def system(*command):
    return subprocess.check_output(command, env={'PATH': SYSTEM_PATH, 'LC_ALL': 'C'}, text=True,
                                   timeout=10).strip()


def host(identity):
    require(os.geteuid() == 0 and platform.system() == 'Linux' and platform.machine() == 'x86_64',
            'requires root in the x86-64 build guest')
    require(socket.gethostname() == bundle.HOST and
            Path('/sys/class/dmi/id/product_uuid').read_text().strip() == identity, 'wrong guest identity')
    os_release = platform.freedesktop_os_release()
    require(os_release.get('ID') == 'ubuntu' and os_release.get('VERSION_ID') == '24.04',
            'requires Ubuntu 24.04')
    require(system('systemd-detect-virt') == 'kvm', 'requires a KVM guest')
    for tool in TOOLS:
        require(shutil.which(tool, path=SYSTEM_PATH), 'missing tool: ' + tool)
    require(any((Path('/usr/share/keyrings') / name).is_file() for name in
                ('ubuntu-archive-keyring.gpg', 'ubuntu-cloudimage-keyring.gpg', 'ubuntu-cdimage-keyring.gpg')),
            'missing Ubuntu keyring')
    return str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))


def workspace():
    directory(DATA)
    require(system('findmnt', '-n', '-o', 'TARGET', '-T', str(DATA)) == str(DATA)
            and DATA.stat().st_dev != DATA.parent.stat().st_dev
            and not os.statvfs(DATA).f_flag & (os.ST_RDONLY | os.ST_NOEXEC), 'requires dedicated writable data mount allowing execution')
    require({p.name for p in DATA.iterdir()} - {'lost+found'} == {'artifacts'}
            and {p.name for p in (DATA / 'artifacts').iterdir()} == {Path(bundle.release.KERNEL_PATH).name},
            'expected a fresh build volume with just the kernel staged')
    require({p.name for p in STAGE.iterdir()} == {PLAN.name, bundle.SCRIPT, Path(bundle.GUEST).name,
                                                Path(bundle.ARCHIVE).name, Path(bundle.IME).name},
            'unexpected staging directory contents')
    available = [line.split() for line in Path('/proc/meminfo').read_text().splitlines()
                 if line.startswith('MemAvailable:')]
    require(len(available) == 1 and len(available[0]) == 3 and available[0][2] == 'kB',
            'cannot determine available memory')
    memory = int(available[0][1]) * 1024
    free = shutil.disk_usage(DATA).free
    require(memory >= 6 * GIB and free >= 24 * GIB, 'requires 6 GiB available memory and 24 GiB free disk')
    return dict(available_memory_bytes=memory, free_bytes=free)


def admission(pin):
    plan = reviewed(protected(PLAN, 16384, metadata=True), pin)
    boot = host(plan['smbios_uuid'])
    limits = {bundle.ARCHIVE: 3 * GIB, bundle.IME: 1 << 20}
    for path, digest in plan['inputs'].items():
        require(protected(Path(path), limits.get(path, 64 << 20)) == digest, 'input digest differs: ' + path)
    return dict(scope='B.3a guest staging only', boot_id=boot, smbios_uuid=plan['smbios_uuid'],
                plan_sha256=pin, inputs=plan['inputs'], qualified=False, **workspace())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--plan-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        require(bundle.release.SHA.fullmatch(args.plan_sha256), 'missing reviewed plan digest')
        result = admission(args.plan_sha256)
    except (Refused, OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as error:
        print(json.dumps({'refused': str(error)}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
