#!/usr/bin/env python3
"""Bounded, networkless jailed boot test. Run only inside agents-cloud-m0-01."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time
import uuid

BASE = Path('/var/lib/agents-cloud')
RUNTIME = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
PINS = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
BUSYBOX_SHA = 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14'


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30)


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python disables assertions; refusing run')
    def interrupted(signum, frame):
        raise RuntimeError('Interrupted; cleaning scoped resources')
    signal.signal(signal.SIGTERM, interrupted)
    if os.geteuid() != 0 or socket.gethostname() != 'agents-cloud-m0-01':
        raise RuntimeError('Run as root only inside the nominated isolated VM')
    if run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() != 'xfs':
        raise RuntimeError('Expected project XFS mount')
    if shutil.disk_usage(BASE).free < 4 * 1024**3:
        raise RuntimeError('Less than 4 GiB free; refusing run')
    lock = open(BASE / 'boot-smoke.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for name, expected in PINS.items():
        if digest(RUNTIME / name) != expected:
            raise RuntimeError('Runtime checksum mismatch: ' + name)
    if digest('/usr/bin/busybox') != BUSYBOX_SHA:
        raise RuntimeError('BusyBox checksum mismatch')
    manifest = json.loads((Path(__file__).with_name('artifacts.json')).read_text())
    kernel = BASE / 'artifacts' / manifest['kernel']['filename']
    if digest(kernel) != manifest['kernel']['sha256']:
        raise RuntimeError('Kernel checksum mismatch')
    ident = 'm0-' + uuid.uuid4().hex[:16]
    report_dir = BASE / 'reports' / ident
    report_dir.mkdir(parents=True, mode=0o700)
    work = BASE / 'runs' / ident
    work.mkdir(parents=True, mode=0o700)
    fc = RUNTIME / 'firecracker-v1.16.0-x86_64'
    jail = work / fc.name / ident / 'root'
    jail.mkdir(parents=True)
    cg = Path('/sys/fs/cgroup/agents-cloud-m0') / ident
    proc = None
    net_created = False
    result = {'id': ident, 'passed': False, 'kernel': manifest['kernel'],
              'harness_sha256': digest(__file__), 'host_kernel': os.uname().release}
    try:
        root = work / 'root-tree'
        for d in ['bin', 'dev', 'proc', 'sys', 'data']:
            (root / d).mkdir(parents=True)
        shutil.copyfile('/usr/bin/busybox', root / 'bin/busybox')
        (root / 'bin/busybox').chmod(0o755)
        for name in ['sh', 'mount', 'sync', 'sleep', 'cat']:
            (root / 'bin' / name).symlink_to('busybox')
        (root / 'init').write_text('''#!/bin/sh
set -eu
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount /dev/vdb /data
echo agents-cloud-block-ok > /data/probe
sync
echo M0_GUEST_READY
sleep 300
''')
        (root / 'init').chmod(0o755)
        shutil.copyfile(kernel, jail / 'vmlinux')
        for name, size in [('root.ext4', 64), ('data.ext4', 32)]:
            with open(jail / name, 'wb') as f:
                f.truncate(size * 1024**2)
            args = ['mkfs.ext4', '-q', '-F']
            if name == 'root.ext4':
                args += ['-d', str(root)]
            run(*args, str(jail / name))
        config = {'boot-source': {'kernel_image_path': '/vmlinux',
                  'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init'},
                  'machine-config': {'vcpu_count': 1, 'mem_size_mib': 256},
                  'drives': [{'drive_id': 'root', 'path_on_host': '/root.ext4', 'is_root_device': True, 'is_read_only': False},
                             {'drive_id': 'data', 'path_on_host': '/data.ext4', 'is_root_device': False, 'is_read_only': False}]}
        (jail / 'config.json').write_text(json.dumps(config))
        for p in jail.iterdir():
            os.chown(p, 61000, 61000)
        run('ip', 'netns', 'add', ident)
        net_created = True
        cmd = [str(RUNTIME / 'jailer-v1.16.0-x86_64'), '--id', ident,
               '--exec-file', str(fc), '--uid', '61000', '--gid', '61000',
               '--chroot-base-dir', str(work), '--netns', '/run/netns/' + ident,
               '--cgroup-version', '2', '--parent-cgroup', 'agents-cloud-m0',
               '--cgroup', 'memory.max=805306368', '--cgroup', 'cpu.max=100000 100000',
               '--cgroup', 'pids.max=64', '--', '--config-file', '/config.json', '--api-sock', '/api.socket']
        with open(report_dir / 'serial.log', 'wb') as serial:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=serial, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                if b'M0_GUEST_READY' in (report_dir / 'serial.log').read_bytes():
                    break
                if proc.poll() is not None:
                    raise RuntimeError('VMM exited before readiness')
                time.sleep(.1)
            else:
                raise TimeoutError('Guest readiness deadline exceeded')
            status = Path(f'/proc/{proc.pid}/status').read_text()
            result['process_status'] = {line.split(':')[0]: line.split(':', 1)[1].strip()
                                        for line in status.splitlines() if line.startswith(('Uid:', 'Gid:', 'Seccomp:'))}
            assert result['process_status']['Uid'].split() == ['61000'] * 4
            assert result['process_status']['Gid'].split() == ['61000'] * 4
            threads = list(Path(f'/proc/{proc.pid}/task').iterdir())
            assert all('Seccomp:\t2' in (t / 'status').read_text() for t in threads)
            assert os.path.samefile(f'/proc/{proc.pid}/root', jail)
            assert os.readlink(f'/proc/{proc.pid}/ns/net') != os.readlink('/proc/self/ns/net')
            assert (cg / 'memory.max').read_text().strip() == '805306368'
            assert (cg / 'cpu.max').read_text().strip() == '100000 100000'
            assert (cg / 'pids.max').read_text().strip() == '64'
            assert str(proc.pid) in (cg / 'cgroup.procs').read_text().split()
            result['seccomp_threads'] = len(threads)
            result['jail_and_limits_verified'] = True
            proc.terminate()
            proc.wait(timeout=10)
        content = run('debugfs', '-R', 'cat /probe', str(jail / 'data.ext4'))
        assert 'agents-cloud-block-ok' in content
        result['data_disk_write_verified'] = True
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        try:
            if net_created:
                run('ip', 'netns', 'del', ident)
            if cg.exists():
                cg.rmdir()
            shutil.rmtree(work)
            result['cleanup_verified'] = not work.exists() and not cg.exists() and not Path('/run/netns', ident).exists()
        except BaseException as exc:
            result['passed'] = False
            result['cleanup_error'] = repr(exc)
            raise
        finally:
            (report_dir / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    main()
