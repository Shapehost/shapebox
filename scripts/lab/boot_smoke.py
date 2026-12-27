#!/usr/bin/env python3
"""Bounded jailed boot test with optional restricted networking. Run only inside agents-cloud-m0-01."""
from lab_identity import require_lab
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import struct
import sys
import time
import uuid

from network import RestrictedNetwork

BASE = Path('/var/lib/agents-cloud')
CGROUP = Path('/sys/fs/cgroup/agents-cloud-m0')
NETNS = Path('/run/netns')
BUSYBOX = Path('/usr/bin/busybox')
RUNTIME = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
PINS = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
BUSYBOX_SHA = 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14'


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30)


def verify_disk_probe(disk):
    # debugfs can exit zero on command errors. Keep diagnostics out of
    # the guest payload and accept only the standard version banner.
    result = subprocess.run(['debugfs', '-R', 'cat /probe', str(disk)],
                            capture_output=True, timeout=30, env=dict(os.environ, LC_ALL='C'))
    banner = rb'debugfs [0-9]+\.[0-9]+\.[0-9]+ \([0-9]{1,2}-[A-Z][a-z]{2}-[0-9]{4}\)\n'
    if (result.returncode != 0 or result.stdout != b'agents-cloud-block-ok\n'
            or not re.fullmatch(banner, result.stderr)):
        raise RuntimeError('Data disk probe readback failed')


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def guest_request(path, request):
    """Firecracker host-initiated vsock connection plus bounded protocol frame."""
    def receive(stream, size):
        data = b''
        while len(data) < size:
            part = stream.recv(size - len(data))
            if not part:
                raise RuntimeError('Guest closed an incomplete frame')
            data += part
        return data
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(10)
        stream.connect(path)
        stream.sendall(b'CONNECT 1024\n')
        handshake = b''
        while not handshake.endswith(b'\n') and len(handshake) < 64:
            handshake += receive(stream, 1)
        if not handshake.startswith(b'OK '):
            raise RuntimeError('Vsock connection rejected: ' + repr(handshake))
        payload = json.dumps(request).encode()
        stream.sendall(struct.pack('!I', len(payload)) + payload)
        size = struct.unpack('!I', receive(stream, 4))[0]
        if not 0 < size <= 65536:
            raise RuntimeError('Guest frame exceeds limit')
        return json.loads(receive(stream, size))



def probe_network(vsock, network, result):
    probes = result['network_probes'] = []
    def execute(name, argv, counter=None):
        before = network.counters()
        response = guest_request(vsock, {'version': 1, 'id': name, 'op': 'exec', 'exec': {
            'argv': ['/bin/busybox'] + argv, 'uid': 0, 'gid': 0, 'cwd': '/',
            'env': [], 'timeout_ms': 5000, 'max_output_bytes': 4096}})
        after = network.counters()
        probes.append({'name': name, 'response': response, 'counters_before': before, 'counters_after': after})
        assert response.get('version') == 1 and response.get('id') == name and not response.get('error')
        execution = response['exec']
        assert not execution.get('canceled') and not execution['truncated']
        if counter:
            assert execution['exit_code'] != 0 or execution['timed_out']
            assert after[counter] > before[counter], 'Expected firewall counter increment: ' + name
        else:
            assert execution['exit_code'] == 0 and not execution['timed_out'], name
    execute('dns-allow', ['nslookup', 'example.com', '1.1.1.1'])
    execute('http-allow', ['wget', '-T', '3', '-q', '-O', '/dev/null', 'http://example.com'])
    execute('private-deny', ['nc', '-w', '1', '192.168.50.141', '443'], 'private_drops')
    execute('metadata-deny', ['nc', '-w', '1', '169.254.169.254', '80'], 'private_drops')
    execute('gateway-deny', ['nc', '-w', '1', network.gateway, '22'], 'host_drops')
    result['restricted_network_verified'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guest-agent', type=Path, help='Optional static Linux guest-agent binary')
    parser.add_argument('--network', action='store_true', help='Restricted IPv4 egress with live allow/deny probes')
    options = parser.parse_args()
    if options.network and not options.guest_agent:
        parser.error('--network requires --guest-agent')
    if not __debug__:
        raise RuntimeError('Optimized Python disables assertions; refusing run')
    def interrupted(signum, frame):
        raise RuntimeError('Interrupted; cleaning scoped resources')
    signal.signal(signal.SIGTERM, interrupted)
    require_lab()
    if run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() != 'xfs':
        raise RuntimeError('Expected project XFS mount')
    if shutil.disk_usage(BASE).free < 4 * 1024**3:
        raise RuntimeError('Less than 4 GiB free; refusing run')
    with open(BASE / 'boot-smoke.lock', 'a') as lock:
        boot(options, lock)


def present(path):
    # Only ENOENT proves absence. A dangling symlink is still a leftover.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def verify_inputs(directory, pins, label):
    for name, expected in pins.items():
        if digest(directory / name) != expected:
            raise RuntimeError(label + ' checksum mismatch: ' + name)


def boot(options, lock):
    require_lab()
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    verify_inputs(RUNTIME, PINS, 'Runtime')
    if digest(BUSYBOX) != BUSYBOX_SHA:
        raise RuntimeError('BusyBox checksum mismatch')
    manifest_bytes = Path(__file__).with_name('artifacts.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    staged = {'boot_smoke.py': digest(__file__),
              'lab_identity.py': digest(Path(__file__).with_name('lab_identity.py')),
              'network.py': digest(Path(__file__).with_name('network.py')),
              'artifacts.json': hashlib.sha256(manifest_bytes).hexdigest()}
    kernel = BASE / 'artifacts' / manifest['kernel']['filename']
    if digest(kernel) != manifest['kernel']['sha256']:
        raise RuntimeError('Kernel checksum mismatch')
    ident = 'm0-' + uuid.uuid4().hex[:16]
    report_dir = BASE / 'reports' / ident
    report_dir.mkdir(parents=True, mode=0o700)
    work = BASE / 'runs' / ident
    work_created = False
    fc = RUNTIME / 'firecracker-v1.16.0-x86_64'
    jail = work / fc.name / ident / 'root'
    cg = CGROUP / ident
    proc = None
    net_created = False
    network = RestrictedNetwork(ident, lock) if options.network else None
    namespace_path = network.namespace_path if network else str(NETNS / ident)
    result = {'id': ident, 'passed': False, 'kernel': manifest['kernel'],
              'harness_sha256': staged['boot_smoke.py'], 'staged_sha256': staged,
              'host_kernel': os.uname().release}
    try:
        if present(cg) or present(Path(namespace_path)):
            raise RuntimeError('Run cgroup or namespace already exists')
        work.mkdir(parents=True, mode=0o700)
        work_created = True
        jail.mkdir(parents=True)
        root = work / 'root-tree'
        for d in ['bin', 'dev', 'proc', 'sys', 'data', 'etc']:
            (root / d).mkdir(parents=True)
        shutil.copyfile(BUSYBOX, root / 'bin/busybox')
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
        if network:
            network_init = f"""/bin/busybox ip link set eth0 up
/bin/busybox ip addr add {network.guest_ip}/{network.prefix} dev eth0
/bin/busybox ip route add default via {network.gateway}
echo nameserver 1.1.1.1 > /etc/resolv.conf
"""
            (root / 'init').write_text((root / 'init').read_text().replace('echo M0_GUEST_READY', network_init + 'echo M0_GUEST_READY'))
        if options.guest_agent:
            shutil.copyfile(options.guest_agent, root / 'bin/guest-agent')
            (root / 'bin/guest-agent').chmod(0o755)
            init = (root / 'init').read_text().replace('echo M0_GUEST_READY', '/bin/guest-agent --port=1024 &\necho M0_GUEST_READY')
            (root / 'init').write_text(init)
            result['guest_agent_sha256'] = digest(root / 'bin/guest-agent')
        (root / 'init').chmod(0o755)
        shutil.copyfile(kernel, jail / 'vmlinux')
        if digest(jail / 'vmlinux') != manifest['kernel']['sha256'] or digest(root / 'bin/busybox') != BUSYBOX_SHA:
            raise RuntimeError('Staged boot input checksum mismatch')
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
        if options.guest_agent:
            config['vsock'] = {'guest_cid': 3, 'uds_path': '/vsock.sock'}
        if network:
            config['network-interfaces'] = [{'iface_id': 'eth0', 'guest_mac': '06:00:0a:fa:00:02', 'host_dev_name': network.tap_name}]
        config_bytes = json.dumps(config).encode('ascii')
        (jail / 'config.json').write_bytes(config_bytes)
        # Only the new disks need first-observation pins. Do not silently
        # adopt a changed kernel or config during filesystem preparation.
        pins = {name: digest(jail / name) for name in ('root.ext4', 'data.ext4')}
        expected = {'config.json': hashlib.sha256(config_bytes).hexdigest(),
                    'vmlinux': manifest['kernel']['sha256']}
        verify_inputs(jail, expected, 'Launch file')
        result['prelaunch_sha256'] = {**pins, **expected}
        for p in jail.iterdir():
            os.chown(p, 61000, 61000)
        if network:
            network.setup()
            result['network_helper_sha256'] = staged['network.py']
        else:
            run('ip', 'netns', 'add', ident)
            net_created = True
        cmd = [str(RUNTIME / 'jailer-v1.16.0-x86_64'), '--id', ident,
               '--exec-file', str(fc), '--uid', '61000', '--gid', '61000',
               '--chroot-base-dir', str(work), '--netns', namespace_path,
               '--cgroup-version', '2', '--parent-cgroup', 'agents-cloud-m0',
               '--cgroup', 'memory.max=805306368', '--cgroup', 'cpu.max=100000 100000',
               '--cgroup', 'pids.max=64', '--', '--config-file', '/config.json', '--api-sock', '/api.socket']
        with open(report_dir / 'serial.log', 'wb') as serial:
            # Staging and network setup can outlive the initial checks. Do
            # not launch on changed bytes or claim a leaf created meanwhile.
            verify_inputs(jail, result['prelaunch_sha256'], 'Launch file')
            verify_inputs(Path(__file__).parent, staged, 'Harness')
            verify_inputs(RUNTIME, PINS, 'Runtime')
            if present(cg):
                raise RuntimeError('Run cgroup appeared during setup')
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=serial, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                serial_path = report_dir / 'serial.log'
                if serial_path.stat().st_size > 2 * 1024**2:
                    raise RuntimeError('Serial log exceeded 2 MiB admission limit')
                with open(serial_path, 'rb') as reader:
                    reader.seek(max(0, serial_path.stat().st_size - 65536))
                    serial_tail = reader.read(65536)
                if b'M0_GUEST_READY' in serial_tail:
                    break
                if proc.poll() is not None:
                    raise RuntimeError('VMM exited before readiness')
                time.sleep(.1)
            else:
                raise TimeoutError('Guest readiness deadline exceeded')
            if options.guest_agent:
                vsock = f'/proc/{proc.pid}/root/vsock.sock'
                ready_deadline = time.monotonic() + 10
                while True:
                    try:
                        ready = guest_request(vsock, {'version': 1, 'id': 'ready', 'op': 'ready'})
                        break
                    except (OSError, RuntimeError):
                        if time.monotonic() >= ready_deadline:
                            raise
                        time.sleep(.1)
                assert ready.get('version') == 1 and ready.get('id') == 'ready' and not ready.get('error')
                assert 'exec-v1' in ready.get('capabilities', [])
                result['guest_ready_response'] = ready
                execution = guest_request(vsock, {'version': 1, 'id': 'exec', 'op': 'exec', 'exec': {
                    'argv': ['/bin/cat', '/data/probe'], 'uid': 0, 'gid': 0, 'cwd': '/',
                    'env': [], 'timeout_ms': 2000, 'max_output_bytes': 4096}})
                result['guest_exec_response'] = execution
                assert execution.get('version') == 1 and execution.get('id') == 'exec' and not execution.get('error')
                ex = execution['exec']
                assert ex['exit_code'] == 0 and not ex['timed_out'] and not ex['truncated']
                assert base64.b64decode(ex['stdout']) == b'agents-cloud-block-ok\n'
                result['vsock_roundtrip_verified'] = True
                if network:
                    probe_network(vsock, network, result)
            status = Path(f'/proc/{proc.pid}/status').read_text()
            result['process_status'] = {line.split(':')[0]: line.split(':', 1)[1].strip()
                                        for line in status.splitlines() if line.startswith(('Uid:', 'Gid:', 'Seccomp:'))}
            assert result['process_status']['Uid'].split() == ['61000'] * 4
            assert result['process_status']['Gid'].split() == ['61000'] * 4
            threads = list(Path(f'/proc/{proc.pid}/task').iterdir())
            assert threads and all('Seccomp:\t2' in (t / 'status').read_text() for t in threads)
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
        verify_disk_probe(jail / 'data.ext4')
        result['data_disk_write_verified'] = True
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        cleanup_errors = []
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=10)
            except Exception as exc:
                cleanup_errors.append('runtime termination: ' + repr(exc))
        runtime_gone = (proc is None or proc.poll() is not None)
        try:
            has_cgroup = present(cg)
            if has_cgroup and (cg / 'cgroup.procs').read_bytes().strip():
                runtime_gone = False
                cleanup_errors.append('cgroup still has processes; retaining runtime files')
        except OSError as exc:
            runtime_gone = False
            cleanup_errors.append('cgroup inspection failed; retaining runtime files: ' + repr(exc))
        # An empty cgroup.procs is a point-in-time observation. Require
        # successful removal before releasing network protection or files.
        if runtime_gone and has_cgroup:
            if proc is None:
                runtime_gone = False
                cleanup_errors.append('unconfirmed cgroup ownership; retaining namespace and runtime files')
            else:
                try:
                    cg.rmdir()
                    if present(cg):
                        raise RuntimeError('cgroup still present')
                except Exception as exc:
                    runtime_gone = False
                    cleanup_errors.append('cgroup removal unverified; retaining namespace and runtime files: ' + repr(exc))
        if runtime_gone:
            actions = []
            if network:
                actions.append(('restricted network', network.cleanup))
            if net_created:
                actions.append(('network namespace', lambda: run('ip', 'netns', 'del', ident)))
            if work_created:
                actions.append(('run files', lambda: shutil.rmtree(work)))
            for name, action in actions:
                try:
                    action()
                except Exception as exc:
                    cleanup_errors.append(name + ': ' + repr(exc))
        try:
            result['cleanup_verified'] = (runtime_gone and not cleanup_errors and not present(work)
                                          and not present(cg) and not present(Path(namespace_path))
                                          and (network is None or not (network.creation_uncertain
                                                                       or network.created_namespace
                                                                       or network.created_link
                                                                       or network.created_table)))
        except OSError as exc:
            result['cleanup_verified'] = False
            cleanup_errors.append('cleanup inspection failed: ' + repr(exc))
        if cleanup_errors or not result['cleanup_verified']:
            result['passed'] = False
            result['cleanup_errors'] = cleanup_errors
        (report_dir / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        # Never relay error text, guest responses or arbitrary manifest fields.
        summary = {k: result[k] for k in ('id', 'passed', 'cleanup_verified', 'harness_sha256', 'staged_sha256',
                   'guest_agent_sha256', 'network_helper_sha256', 'prelaunch_sha256',
                   'data_disk_write_verified', 'jail_and_limits_verified', 'vsock_roundtrip_verified',
                   'restricted_network_verified') if k in result}
        summary.update(runtime_sha256=PINS, busybox_sha256=BUSYBOX_SHA, python_version=list(sys.version_info[:3]))
        text = json.dumps(summary, indent=2) + '\n'
        (report_dir / 'summary.json').write_text(text)
        print(text, end='', flush=True)
        if cleanup_errors or not result['cleanup_verified']:
            raise RuntimeError('Scoped cleanup incomplete; see retained receipt')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit('Boot smoke failed. Check prerequisites and any private run receipt.')
