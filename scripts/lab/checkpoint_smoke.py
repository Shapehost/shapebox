#!/usr/bin/env python3
"""One owned disk-idle full checkpoint/restore experiment; not a recovery service."""
from lab_identity import require_lab
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time
import uuid

from boot_smoke import BASE, RUNTIME, PINS, BUSYBOX_SHA, digest, guest_request, present, run

UID = 61000
DRIVER = Path('/opt/agents-cloud-lab/lab-runtime')
FC = RUNTIME / 'firecracker-v1.16.0-x86_64'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fsync_path(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def clone(source, destination, writable=False):
    run('cp', '--reflink=always', str(source), str(destination))
    os.chown(destination, UID if writable else 0, UID)
    destination.chmod(0o600 if writable else 0o440)


def verify_artifact(path, expected):
    require(path.stat().st_size == expected['bytes'] and digest(path) == expected['sha256'],
            'Checkpoint integrity failed: ' + path.name)


def corruption_negatives(checkpoint, manifest, work):
    """Only disposable copies are corrupted; none are passed to Firecracker."""
    evidence = []
    for name, expected in manifest['artifacts'].items():
        for mutation in ('bit_flip', 'truncate'):
            candidate = work / ('negative-' + name)
            clone(checkpoint / name, candidate, writable=True)
            with open(candidate, 'r+b') as stream:
                if mutation == 'truncate':
                    stream.truncate(expected['bytes'] - 1)
                else:
                    old = stream.read(1)
                    stream.seek(0)
                    stream.write(bytes([old[0] ^ 1]))
                stream.flush()
                os.fsync(stream.fileno())
            try:
                verify_artifact(candidate, expected)
            except RuntimeError:
                evidence.append({'artifact': name, 'mutation': mutation, 'rejected': True})
            else:
                raise RuntimeError('Integrity gate accepted ' + mutation + ': ' + name)
            finally:
                candidate.unlink()
    return evidence


def counter_state(runtime):
    pid = runtime.execute('/bin/cat', '/run/counter.pid')
    require(pid.isdigit(), 'Invalid counter PID')
    stat = runtime.execute('/bin/cat', '/proc/' + pid + '/stat')
    # Fields after comm's closing parenthesis begin at field 3; starttime is 22.
    starttime = stat.rsplit(')', 1)[1].split()[19]
    value = int(runtime.execute('/bin/cat', '/run/counter'))
    return {'pid': pid, 'starttime': starttime, 'value': value}


class Runtime:
    def __init__(self, name, work, reports):
        self.name = name
        self.work = work / name
        self.jail = self.work / FC.name / name / 'root'
        self.jail.mkdir(parents=True, mode=0o700)
        self.cg = Path('/sys/fs/cgroup/agents-cloud-m0') / name
        self.namespace = Path('/run/netns') / name
        self.proc = None
        self.log = None
        self._namespace_state = 'unused'
        self.log_path = reports / (name + '-serial.log')

    def _create_namespace(self):
        require(self._namespace_state == 'unused', 'Namespace setup already attempted')
        # A timeout or interruption may follow a successful kernel operation.
        # Neither the name nor its presence alone proves this run created it.
        self._namespace_state = 'creation unconfirmed'
        require(not present(self.namespace), 'Namespace already exists')
        run('ip', 'netns', 'add', self.name)
        self._namespace_state = 'owned'

    def _remove_namespace(self):
        if self._namespace_state in ('unused', 'removed'):
            return
        require(self._namespace_state == 'owned',
                f'{self.name}: namespace {self._namespace_state}; inspect ownership before cleanup')
        self._namespace_state = 'deletion unconfirmed'
        run('ip', 'netns', 'del', self.name)
        require(not present(self.namespace), 'Namespace remains after deletion')
        self._namespace_state = 'removed'

    def launch(self, boot=False):
        self._create_namespace()
        command = [str(RUNTIME / 'jailer-v1.16.0-x86_64'), '--id', self.name,
                   '--exec-file', str(FC), '--uid', str(UID), '--gid', str(UID),
                   '--chroot-base-dir', str(self.work), '--netns', str(self.namespace),
                   '--cgroup-version', '2', '--parent-cgroup', 'agents-cloud-m0',
                   '--cgroup', 'memory.max=805306368', '--cgroup', 'cpu.max=100000 100000',
                   '--cgroup', 'pids.max=64', '--', '--api-sock', '/api.socket']
        if boot:
            command += ['--config-file', '/config.json']
        self.log = open(self.log_path, 'wb')
        self.proc = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            self.alive()
            if (self.jail / 'api.socket').exists():
                return
            time.sleep(.05)
        raise TimeoutError('VMM API socket did not appear')

    def alive(self):
        require(self.proc is not None and self.proc.poll() is None, 'VMM exited unexpectedly')
        require(self.log_path.stat().st_size < 2 * 1024**2, 'Serial log exceeded 2 MiB')

    def api(self, action, snapshot=False):
        self.alive()
        # /proc PID/root avoids long sockaddr_un paths and resolves the active jail.
        command = [str(DRIVER), '--socket', f'/proc/{self.proc.pid}/root/api.socket',
                   '--action', action, '--timeout', '20s']
        if snapshot:
            command += ['--memory-path', '/memory.bin', '--state-path', '/state.bin']
        return json.loads(run(*command))

    def request(self, request):
        self.alive()
        reply = guest_request(f'/proc/{self.proc.pid}/root/vsock.sock', request)
        require(reply.get('version') == 1 and reply.get('id') == request['id'] and not reply.get('error'),
                'Guest response rejected: ' + repr(reply))
        return reply

    def ready(self):
        deadline = time.monotonic() + 45
        last = None
        while time.monotonic() < deadline:
            try:
                reply = self.request({'version': 1, 'id': 'ready', 'op': 'ready'})
                require('exec-v1' in reply.get('capabilities', []), 'Missing exec capability')
                return reply
            except (OSError, RuntimeError) as exc:
                last = exc
                self.alive()
                time.sleep(.1)
        raise TimeoutError('Guest readiness failed: ' + repr(last))

    def execute(self, *argv):
        reply = self.request({'version': 1, 'id': 'exec', 'op': 'exec', 'exec': {
            'argv': list(argv), 'uid': 0, 'gid': 0, 'cwd': '/', 'env': [],
            'timeout_ms': 2000, 'max_output_bytes': 4096}})
        value = reply['exec']
        require(value['exit_code'] == 0 and not value.get('timed_out') and
                not value.get('canceled') and not value.get('truncated'), 'Guest exec failed')
        return base64.b64decode(value.get('stdout', '')).decode().strip()

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.log is not None:
            self.log.close()
        require(not self.cg.exists() or not (self.cg / 'cgroup.procs').read_text().strip(),
                'VMM cgroup still populated; retain backing files')

    def cleanup(self):
        self.stop()
        errors = []
        for label, operation in [
            ('namespace', self._remove_namespace),
            ('cgroup', lambda: self.cg.rmdir() if self.cg.exists() else None),
            ('run files', lambda: shutil.rmtree(self.work) if self.work.exists() else None),
        ]:
            try:
                operation()
            except Exception as exc:
                errors.append(label + ': ' + repr(exc))
        if errors:
            raise RuntimeError('; '.join(errors))


def build_source(runtime, kernel, agent):
    tree = runtime.work / 'root-tree'
    for name in ['bin', 'dev', 'proc', 'sys', 'data', 'run']:
        (tree / name).mkdir(parents=True)
    shutil.copyfile('/usr/bin/busybox', tree / 'bin/busybox')
    (tree / 'bin/busybox').chmod(0o755)
    for name in ['sh', 'mount', 'sync', 'sleep', 'cat', 'mv']:
        (tree / 'bin' / name).symlink_to('busybox')
    shutil.copyfile(agent, tree / 'bin/guest-agent')
    (tree / 'bin/guest-agent').chmod(0o755)
    (tree / 'counter.sh').write_text('''#!/bin/sh
n=0
while :; do
 n=$((n + 1))
 echo "$n" > /run/counter.next
 mv /run/counter.next /run/counter
 sleep 0.1
done
''')
    (tree / 'init').write_text('''#!/bin/sh
set -eu
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount /dev/vdb /data
mount -t tmpfs tmpfs /run
cat /proc/sys/kernel/random/boot_id > /data/boot-marker
cat /proc/sys/kernel/random/boot_id > /root-marker
sync
/bin/sh /counter.sh &
echo $! > /run/counter.pid
while [ ! -s /run/counter ]; do sleep 0.1; done
/bin/guest-agent --port=1024 &
while :; do sleep 300; done
''')
    (tree / 'init').chmod(0o755)
    shutil.copyfile(kernel, runtime.jail / 'vmlinux')
    for name, size in [('root.ext4', 64), ('data.ext4', 32)]:
        disk = runtime.jail / name
        with open(disk, 'wb') as stream:
            stream.truncate(size * 1024**2)
        args = ['mkfs.ext4', '-q', '-F']
        if name == 'root.ext4':
            args += ['-d', str(tree)]
        run(*args, str(disk))
    config = {'boot-source': {'kernel_image_path': '/vmlinux',
              'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init'},
              'machine-config': {'vcpu_count': 1, 'mem_size_mib': 256},
              'drives': [{'drive_id': 'root', 'path_on_host': '/root.ext4', 'is_root_device': True, 'is_read_only': False},
                         {'drive_id': 'data', 'path_on_host': '/data.ext4', 'is_root_device': False, 'is_read_only': False}],
              'vsock': {'guest_cid': 3, 'uds_path': '/vsock.sock'}}
    (runtime.jail / 'config.json').write_text(json.dumps(config))
    for item in runtime.jail.iterdir():
        os.chown(item, UID, UID)



def clock_observation(runtime):
    before = time.time()
    guest = int(runtime.execute('/bin/busybox', 'date', '+%s'))
    after = time.time()
    require(after - before <= 3, 'Clock observation exceeded latency budget')
    return {'guest_unix_seconds': guest, 'host_before': before, 'host_after': after,
            'skew_seconds': guest - (before + after) / 2}


def set_guest_clock(runtime, offset_seconds):
    seconds, nanos = divmod(time.time_ns() + offset_seconds * 1000000000, 1000000000)
    value = {'unix_seconds': seconds, 'nanoseconds': nanos}
    reply = runtime.request({'version': 1, 'id': 'clock', 'op': 'clock_sync', 'clock': value})
    require(reply.get('clock') == value, 'Clock acknowledgement mismatch')
    observed = clock_observation(runtime)
    require(abs(observed['skew_seconds'] - offset_seconds) <= 3, 'Guest clock correction failed')
    return {'response': reply, 'observation': observed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guest-agent', type=Path, required=True)
    parser.add_argument('--skip-corruption-negatives', action='store_true', help='Cycle runner: negatives already proved in first cycle')
    parser.add_argument('--sync-clock', action='store_true', help='Skew source clock then verify restored skew and host correction')
    options = parser.parse_args()
    require_lab()
    require(run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() == 'xfs', 'XFS required')
    require(shutil.disk_usage(BASE).free >= 4 * 1024**3, 'Insufficient checkpoint headroom')
    lock = open(BASE / 'boot-smoke.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for name, expected in PINS.items():
        require(digest(RUNTIME / name) == expected, 'Runtime checksum mismatch')
    require(digest('/usr/bin/busybox') == BUSYBOX_SHA, 'BusyBox checksum mismatch')
    pins = json.loads(Path(__file__).with_name('artifacts.json').read_text())
    kernel = BASE / 'artifacts' / pins['kernel']['filename']
    require(digest(kernel) == pins['kernel']['sha256'], 'Kernel checksum mismatch')
    require(options.guest_agent.is_file() and DRIVER.is_file(), 'Build guest-agent and lab-runtime first')
    ident = 'ck-' + uuid.uuid4().hex[:12]
    report = BASE / 'reports' / ident
    report.mkdir(parents=True, mode=0o700)
    work = BASE / 'runs' / ident
    work.mkdir(parents=True, mode=0o700)
    result = {'id': ident, 'passed': False, 'harness_sha256': digest(__file__),
              'boot_helpers_sha256': digest(Path(__file__).with_name('boot_smoke.py')),
              'guest_agent_sha256': digest(options.guest_agent), 'driver_sha256': digest(DRIVER),
              'host_kernel': os.uname().release, 'kernel': pins['kernel'], 'steps': []}
    runtimes = []
    checkpoint = work / 'checkpoint'
    started = time.monotonic()
    previous_step = started
    result['phase_timings_seconds'] = {}
    def step(value):
        nonlocal previous_step
        now = time.monotonic()
        result['phase_timings_seconds'][value] = round(now - previous_step, 6)
        previous_step = now
        result['steps'].append(value)
    def interrupted(signum, frame):
        raise RuntimeError('Interrupted; scoped cleanup required')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        source = Runtime(ident + '-src', work, report)
        runtimes.append(source)
        build_source(source, kernel, options.guest_agent)
        source.launch(boot=True)
        source_ready = source.ready()
        step('source_build_boot_and_ready')
        if options.sync_clock:
            require('clock-sync-v1' in source_ready.get('capabilities', []), 'Missing clock capability')
            result['clock_source_skew'] = set_guest_clock(source, -3600)
            step('source_guest_clock_intentionally_skewed')
        boot_id = source.execute('/bin/cat', '/proc/sys/kernel/random/boot_id')
        require(source.execute('/bin/cat', '/data/boot-marker') == boot_id, 'Initial data marker mismatch')
        require(source.execute('/bin/cat', '/root-marker') == boot_id, 'Initial root marker mismatch')
        before = counter_state(source)
        deadline = time.monotonic() + 5
        while before['value'] < 3 and time.monotonic() < deadline:
            time.sleep(.1)
            before = counter_state(source)
        require(before['value'] >= 3, 'Counter did not advance before checkpoint')
        result['counter_before'] = before
        source.execute('/bin/sync')
        step('guest_sync_disk_idle_tmpfs_counter_running')
        result['pause'] = source.api('pause')
        step('pause_acknowledged')
        result['snapshot'] = source.api('snapshot', snapshot=True)
        step('full_memory_device_snapshot_while_paused')
        checkpoint.mkdir(mode=0o700)
        for name in ['memory.bin', 'state.bin', 'root.ext4', 'data.ext4']:
            clone(source.jail / name, checkpoint / name)
            fsync_path(checkpoint / name)
        cpu = {}
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if ':' in line:
                key, value = line.split(':', 1)
                if key.strip() in ['vendor_id', 'model name', 'cpu family', 'model', 'stepping', 'microcode', 'flags'] and key.strip() not in cpu:
                    cpu[key.strip()] = value.strip()
        manifest = {'cpu_fingerprint': cpu, 'vsock_cid': 3, 'network_devices': [], 'generation': ident, 'boot_id': boot_id, 'vcpu_count': 1, 'mem_size_mib': 256,
                    'disk_order': ['root.ext4', 'data.ext4'], 'jailed_paths': ['/root.ext4', '/data.ext4'],
                    'firecracker': '1.16.0', 'jailer': '1.16.0', 'host_kernel': os.uname().release,
                    'kernel_sha256': digest(kernel),
                    'artifacts': {name: {'bytes': (checkpoint / name).stat().st_size,
                                        'sha256': digest(checkpoint / name)}
                                  for name in ['memory.bin', 'state.bin', 'root.ext4', 'data.ext4']}}
        temporary = checkpoint / 'manifest.tmp'
        temporary.write_text(json.dumps(manifest, indent=2) + '\n')
        fsync_path(temporary)
        os.replace(temporary, checkpoint / 'manifest.json')
        fsync_path(checkpoint)
        fsync_path(work)
        (report / 'checkpoint-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        step('all_disks_cloned_and_local_manifest_fsynced')
        if not options.skip_corruption_negatives:
            result['corruption_negatives'] = corruption_negatives(checkpoint, manifest, work)
            step('eight_corrupt_artifact_copies_rejected_before_load')
        else:
            result['corruption_negatives_skipped'] = True
        source_pid = source.proc.pid
        source.stop()
        require(not Path('/proc', str(source_pid)).exists(), 'Original process still exists')
        step('source_terminated_reaped_and_cgroup_empty')
        restored = Runtime(ident + '-dst', work, report)
        runtimes.append(restored)
        for name, expected in manifest['artifacts'].items():
            verify_artifact(checkpoint / name, expected)
        for name in ['root.ext4', 'data.ext4']:
            clone(checkpoint / name, restored.jail / name, writable=True)
        # Keep the immutable memory inode referenced until restored VMM has exited.
        for name in ['memory.bin', 'state.bin']:
            os.link(checkpoint / name, restored.jail / name)
        restored.launch()
        result['load'] = restored.api('load', snapshot=True)
        step('restore_prepare_launch_and_load_paused')
        result['resume'] = restored.api('resume')
        restored_ready = restored.ready()
        step('restore_resume_and_ready')
        if options.sync_clock:
            require('clock-sync-v1' in restored_ready.get('capabilities', []), 'Missing restored clock capability')
            result['clock_before_correction'] = clock_observation(restored)
            # Snapshot downtime may increase the intentional skew; it must remain
            # visibly wrong before applying the host's new realtime value.
            require(result['clock_before_correction']['skew_seconds'] < -3500,
                    'Expected intentionally skewed restored guest clock')
            result['clock_after_correction'] = set_guest_clock(restored, 0)
            step('restored_guest_clock_corrected_within_three_seconds')
        require(restored.execute('/bin/cat', '/proc/sys/kernel/random/boot_id') == boot_id, 'Cold boot or changed execution identity')
        require(restored.execute('/bin/cat', '/data/boot-marker') == boot_id, 'Restored data generation mismatch')
        require(restored.execute('/bin/cat', '/root-marker') == boot_id, 'Restored root generation mismatch')
        after = counter_state(restored)
        require((after['pid'], after['starttime']) == (before['pid'], before['starttime']),
                'Counter process identity changed')
        require(after['value'] >= before['value'], 'Counter state went backwards')
        result['counter_after_restore'] = after
        deadline = time.monotonic() + 5
        advanced = after
        while advanced['value'] <= after['value'] and time.monotonic() < deadline:
            time.sleep(.1)
            advanced = counter_state(restored)
        require((advanced['pid'], advanced['starttime']) == (before['pid'], before['starttime']) and
                advanced['value'] > after['value'], 'Restored counter failed to continue')
        result['counter_continued'] = advanced
        step('same_running_counter_process_preserved_and_advanced')
        require(not Path('/proc', str(source_pid)).exists(), 'Original PID unexpectedly present')
        require(os.path.samefile(checkpoint / 'memory.bin', restored.jail / 'memory.bin'), 'Memory backing reference lost')
        require(digest(checkpoint / 'memory.bin') == manifest['artifacts']['memory.bin']['sha256'], 'Memory file mutated during restore')
        step('same_boot_id_root_data_and_new_vsock_connections_verified')
        restored.stop()
        step('restored_runtime_exited_before_memory_release')
        result['boot_id'] = boot_id
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        errors = []
        for runtime in reversed(runtimes):
            try:
                runtime.cleanup()
            except BaseException as exc:
                errors.append(runtime.name + ': ' + repr(exc))
        if not errors:
            try:
                shutil.rmtree(work)
            except BaseException as exc:
                errors.append('run files: ' + repr(exc))
        result['cleanup_verified'] = not errors and not work.exists()
        result['total_seconds'] = round(time.monotonic() - started, 6)
        if errors:
            result['passed'] = False
            result['cleanup_errors'] = errors
        (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2), flush=True)
        if errors:
            raise RuntimeError('Checkpoint cleanup incomplete; preserve retained backing files')


if __name__ == '__main__':
    main()
