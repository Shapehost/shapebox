#!/usr/bin/env python3
"""Boot only a scheduled-recovery test handoff in its own offline KVM guest."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import uuid

HERE = Path(__file__).absolute().parent
if __name__ == '__main__':
    if not sys.flags.isolated or not sys.dont_write_bytecode or os.geteuid() != 0:
        raise SystemExit('Requires isolated python3 -IB in the disposable guest')
    for item in (Path(__file__).absolute(), HERE, *HERE.parents):
        st = item.lstat()
        if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise SystemExit('Unsafe harness path')
    sys.path.insert(0, str(HERE))

from android_persistent_acceptance import PersistentRuntime, canonical, digest, private_read, unique_object
from boot_smoke import BASE, CGROUP, NETNS, PINS, RUNTIME
from checkpoint_smoke import Runtime, UID, clone, fsync_path, require
from lab_identity import LABS
from paired_snapshot_fixture import ForkQueue, observe_markers, read_fork_identity

HOME = BASE / 'ops19'
INPUT = HOME / 'ops19-handoff'
WORK = HOME / 'cold-work'
RESULT = HOME / 'cold-result.json'
KERNEL = 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2'
ARTIFACTS = ('initrd', 'architecture', 'helper', 'firecracker', 'jailer', 'kernel', 'rootfs', 'data_disk')
ROLES = ('rootfs', 'data_disk')
DISKS = ('root.ext4', 'data.ext4')
LIMITS = {'memory.max': '805306368', 'cpu.max': '100000 100000', 'pids.max': '64'}
PREFIX = 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init '
CANCELLED = False


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hexstr(value, size=64):
    return isinstance(value, str) and len(value) == size and bool(re.fullmatch('[a-f0-9]+', value))


def uuidstr(value):
    return isinstance(value, str) and bool(re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value)) and uuid.UUID(value).int != 0


def document(raw, pin):
    require(hexstr(pin) and sha(raw) == pin, 'Metadata pin')
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(type(value) is dict and type(value.get('version')) is int and value['version'] == 1, 'Schema')
    return value


def plan(raw, pin):
    p = document(raw, pin)
    pins = {'handoff_sha256', 'artifacts_sha256', 'guest_agent_sha256', 'bootstrap_sha256'}
    require(set(p) == pins | {'version', 'hostname', 'smbios_uuid', 'source_machine_id', 'source_hostname', 'challenge'}
            and all(hexstr(p[k]) for k in pins) and hexstr(p['challenge'], 32)
            and hexstr(p['source_machine_id'], 32), 'Plan fields')
    for key in ('hostname', 'source_hostname'):
        require(isinstance(p[key], str) and re.fullmatch('[a-z0-9][a-z0-9.-]{0,62}', p[key]), 'Hostname')
    require(uuidstr(p['smbios_uuid']) and p['smbios_uuid'] not in LABS.values()
            and p['hostname'] not in LABS, 'Protected host')
    return p


def handoff(raw, p):
    h = document(raw, p['handoff_sha256'])
    pins = {'backup_manifest_sha256', 'artifacts_sha256', 'publication_manifest_sha256',
            'snapshot_manifest_sha256', 'command_sha256'}
    require(set(h) == pins | {'version', 'scope', 'simulated', 'guest_booted', 'installed_recovery',
                              'artifacts', 'publication_id', 'network_mode', 'restore_identity', 'kernel_args'}
            and all(hexstr(h[k]) for k in pins) and hexstr(h['publication_id'], 32)
            and h['scope'] == 'disposable_scheduled_fenced_disk_fixture'
            and h['network_mode'] == 'isolated_no_nic'
            and h['simulated'] == ['source_runtime', 'shutdown', 'qualification', 'helper']
            and h['guest_booted'] is False and h['installed_recovery'] is False, 'Fixture scope')
    a = h['artifacts']
    require(type(a) is dict and tuple(a) == ARTIFACTS and a['architecture'] == 'amd64'
            and all(hexstr(v) for k, v in a.items() if k != 'architecture')
            and sha(canonical(a)) == h['artifacts_sha256'] == p['artifacts_sha256']
            and a['kernel'] == KERNEL and a['rootfs'] != a['data_disk']
            and len({a['helper'], p['bootstrap_sha256'], p['guest_agent_sha256']}) == 3, 'Artifact set')
    for name, pin in PINS.items():
        require(a[name.split('-')[0]] == pin, 'VMM pins')
    identity = h['restore_identity']
    ids = ('snapshot_id', 'machine_id', 'operation_id')
    require(type(identity) is dict and tuple(identity) == ('version', *ids, 'nonce')
            and type(identity['version']) is int and identity['version'] == 1
            and all(hexstr(identity[key], 32) for key in ids) and hexstr(identity['nonce']), 'Identity')
    payload = base64.urlsafe_b64encode(canonical(identity)).decode().rstrip('=')
    require(h['kernel_args'] == 'ac.boot=fork ac.fork=' + payload, 'Fork authority')
    return h


def protected(path, private=False):
    for directory in (path, *path.parents):
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022, 'Directory trust')
    if private:
        require(stat.S_IMODE(path.stat().st_mode) == 0o700 and path.stat().st_dev == BASE.stat().st_dev,
                'Private directory')


def regular(path, owner=0, executable=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
            and 0 < info.st_size <= 128 << 20, 'File identity')
    mode = stat.S_IMODE(info.st_mode)
    require(mode in ((0o500, 0o550, 0o555, 0o700, 0o750, 0o755) if executable else (0o400, 0o600)),
            'File mode')
    return info


def host_call(*args):
    return subprocess.check_output(args, timeout=15, stderr=subprocess.DEVNULL, text=True).strip()


def isolated():
    require(os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net') and
            {x.name for x in Path('/sys/class/net').iterdir()} == {'lo'} and
            not host_call('ss', '-H', '-ltn'), 'Outer network')
    for path in Path('/sys/bus/pci/devices').glob('*/class'):
        require(not path.read_text().startswith('0x02'), 'PCI NIC')
    for path in Path('/sys/bus/virtio/devices').glob('*/device'):
        require(int(path.read_text(), 0) not in (1, 3, 9, 19, 26), 'External transport')
    for row in Path('/proc/self/mountinfo').read_text().splitlines():
        kind = row.split(' - ', 1)[1].split()[0]
        require(kind not in ('9p', 'virtiofs', 'nfs', 'nfs4', 'cifs', 'smb3', 'fuse.sshfs')
                and not row.split()[4].startswith(str(BASE) + '/'), 'Shared or nested mount')


def admit(p):
    osinfo = platform.freedesktop_os_release()
    require(os.getuid() == os.geteuid() == 0 and platform.machine() == 'x86_64'
            and osinfo.get('ID') == 'ubuntu' and osinfo.get('VERSION_ID') == '24.04'
            and host_call('systemd-detect-virt', '--vm') == 'kvm'
            and socket.gethostname() == p['hostname']
            and Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == p['smbios_uuid'],
            'Disposable KVM identity')
    isolated()
    require({'cpu', 'memory', 'pids'} <= set(Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()),
            'Missing cgroup v2 controllers')
    with open('/dev/kvm', 'rb+', buffering=0) as kvm:
        require(stat.S_ISCHR(os.fstat(kvm.fileno()).st_mode) and fcntl.ioctl(kvm, 0xAE00, 0) == 12, 'KVM')
    require(host_call('findmnt', '-n', '-o', 'FSTYPE', '-M', str(BASE)) == 'xfs'
            and not os.statvfs(BASE).f_flag & (os.ST_NODEV | os.ST_NOEXEC | os.ST_RDONLY)
            and shutil.disk_usage(BASE).free >= 1 << 30, 'Dedicated XFS')
    protected(NETNS)
    require(not any(NETNS.iterdir()) and not any(os.path.lexists(x) for x in (CGROUP, WORK, RESULT)),
            'Prior runtime or result')


def verified_inputs(p):
    protected(INPUT, private=True)
    protected(RUNTIME)
    require({x.name for x in INPUT.iterdir()} == {*DISKS, 'handoff.json'}, 'Handoff layout')
    path = INPUT / 'handoff.json'
    regular(path)
    h = handoff(private_read(path, 4096), p)
    a = h['artifacts']
    for name, pin in PINS.items():
        regular(RUNTIME / name, executable=True)
        require(digest(RUNTIME / name) == pin, 'VMM bytes')
    for name, pin in (('guest-agent', p['guest_agent_sha256']), ('node-agent', a['helper']),
                      ('guest-bootstrap', p['bootstrap_sha256']), ('vmlinux', a['kernel']), ('initrd', a['initrd'])):
        regular(HOME / name)
        require(digest(HOME / name) == pin, 'Boot bytes')
    bootstrap = private_read(HOME / 'guest-bootstrap', 64 << 20)
    archive = runpy.run_path(str(HERE / 'build-guest-initramfs.py'))['archive']
    require(sha(archive(bootstrap)) == a['initrd'], 'Bootstrap in initrd')
    uuids = {check_disk(INPUT / name, 0, a[role])[1] for name, role in zip(DISKS, ROLES)}
    require(len(uuids) == 2, 'Duplicate input filesystem')
    return h


def check_disk(path, owner, pin=None):
    info = regular(path, owner)
    require(info.st_size == 128 << 20 and info.st_dev == BASE.stat().st_dev, 'Disk geometry')
    with open(path, 'r+b' if owner == UID else 'rb') as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), 'Disk changed')
        if owner == UID:
            os.fsync(stream.fileno())
        stream.seek(1024)
        sb = stream.read(1024)
    require(sb[0x38:0x3c] == b'\x53\xef\x01\x00' and any(sb[0x68:0x78])
            and struct.unpack_from('<III', sb, 0x5c) == (0x3c, 0x2c2, 0x46b)
            and not any(sb[0xe8:0xec] + sb[0x194:0x198] + sb[0x280:0x284]), 'Dirty ext4')
    actual = digest(path)
    require(pin is None or pin == actual, 'Wrong disk')
    subprocess.run(['e2fsck', '-fn', str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=40)
    require(os.path.samestat(info, path.lstat()) and path.stat().st_ctime_ns == info.st_ctime_ns, 'Disk changed')
    return actual, sb[0x68:0x78]


def config(h):
    return {'boot-source': {'kernel_image_path': '/vmlinux', 'initrd_path': '/initrd',
                            'boot_args': PREFIX + h['kernel_args']},
            'machine-config': {'vcpu_count': 1, 'mem_size_mib': 256},
            'drives': [dict(drive_id=name[:-5], path_on_host='/' + name,
                            is_root_device=i == 0, is_read_only=False) for i, name in enumerate(DISKS)],
            'vsock': {'guest_cid': 3, 'uds_path': '/vsock.sock'}}


def stage(rt, h, previous):
    require(not any(rt.jail.iterdir()), 'Stale jail')
    pins = {}
    for name in ('vmlinux', 'initrd'):
        pins[name] = h['artifacts']['kernel' if name == 'vmlinux' else name]
        shutil.copyfile(HOME / name, rt.jail / name)
    raw = canonical(config(h))
    (rt.jail / 'config.json').write_bytes(raw)
    pins['config.json'] = sha(raw)
    for name in pins:
        path = rt.jail / name
        path.chmod(0o400)
        os.chown(path, UID, UID)
    pair = {}
    for name, role in zip(DISKS, ROLES):
        path = rt.jail / name
        if previous is None:
            clone(INPUT / name, path, writable=True)
            pins[name] = h['artifacts'][role]
        else:
            source, prior = previous
            before = regular(source / name, UID)
            os.rename(source / name, path)
            require(os.path.samestat(before, path.lstat()), 'Reopen replaced disk')
            pins[name] = prior[name][0]
        pair[name] = check_disk(path, UID, pins[name])
        require(not os.path.samefile(INPUT / name, path), 'Aliased disk')
    require(pair[DISKS[0]][1] != pair[DISKS[1]][1], 'Duplicate filesystem')
    for name, pin in pins.items():
        require(digest(rt.jail / name) == pin, 'Launch input changed')
    for name, pin in PINS.items():
        require(digest(RUNTIME / name) == pin, 'Launcher changed')
    return pair, pins['config.json']


class Guest(Runtime):
    # Reuse the bounded vsock framing and Linux cgroup profile. No serial data is saved.
    def __init__(self):
        super().__init__('ops19-' + uuid.uuid4().hex[:12], WORK, WORK)
        self.log_path = Path(os.devnull)
        self.namespace_id = self.groups = None

    def alive(self):
        require(not CANCELLED, 'Cancelled')
        super().alive()

    def _create_namespace(self):
        super()._create_namespace()
        self.namespace_id = self.namespace.stat()

    def request(self, q):
        r = PersistentRuntime.request(self, q)
        require(type(r['version']) is int and 'error' not in r, 'Unexpected reply')
        return r

    def script(self, script):
        body = dict(argv=['/bin/sh', '-eu', '-c', script], uid=0, gid=0, cwd='/',
                    env=['PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL=C'],
                    timeout_ms=8000, max_output_bytes=8192)
        r = self.request(dict(version=1, id=uuid.uuid4().hex, op='exec', exec=body))
        require(set(r) == {'version', 'id', 'exec'}, 'Exec envelope')
        return stdout(r['exec'])

    def own_groups(self):
        self.alive()
        require((self.cg / 'cgroup.procs').read_text().split() == [str(self.proc.pid)], 'Cgroup owner')
        self.groups = {path: path.stat() for path in (self.cg, CGROUP)}

    def proof(self):
        self.alive()
        proc = Path('/proc') / str(self.proc.pid)
        require(os.path.samefile(proc / 'root', self.jail) and os.path.samefile(proc / 'ns/net', self.namespace)
                and os.path.samestat(self.namespace_id, self.namespace.stat())
                and not os.path.samefile(proc / 'ns/net', '/proc/self/ns/net'), 'Jail')
        with (proc / 'exe').open('rb') as binary:
            require(hashlib.file_digest(binary, 'sha256').hexdigest() == PINS['firecracker-v1.16.0-x86_64'],
                    'Running executable')
        require((self.cg / 'cgroup.procs').read_text().split() == [str(self.proc.pid)] and
                all((self.cg / name).read_text().strip() == value for name, value in LIMITS.items()), 'Cgroup')
        require(all(os.path.samestat(old, path.stat()) for path, old in self.groups.items()), 'Cgroup changed')
        tasks = list((proc / 'task').iterdir())
        require(tasks, 'No tasks')
        for task in tasks:
            fields = dict(x.split(':', 1) for x in (task / 'status').read_text().splitlines() if ':' in x)
            require(fields['Uid'].split() == fields['Gid'].split() == [str(UID)] * 4
                    and fields['Seccomp'].strip() == '2' and int(fields['CapEff'], 16) == 0
                    and int(fields['CapPrm'], 16) == 0, 'VMM confinement')
        links = json.loads(host_call('ip', '-n', self.name, '-j', 'link', 'show'))
        require([link['ifname'] for link in links] == ['lo'], 'Unexpected jail interface')
        isolated()
        self.alive()

    def release(self):
        self.stop()  # A still-running process is terminated only on a failed cycle.
        if self.namespace_id is not None:
            require(os.path.samestat(self.namespace_id, self.namespace.stat()), 'Namespace changed')
            self._remove_namespace()
        if self.groups:
            for path, old in self.groups.items():
                require(os.path.samestat(old, path.stat()) and not (path / 'cgroup.procs').read_text().strip(),
                        'Cgroup still in use')
                path.rmdir()
        require(not os.path.lexists(self.namespace) and not os.path.lexists(CGROUP), 'Residual resources')


def stdout(value):
    expected = dict(exit_code=0, timed_out=False, canceled=False, truncated=False)
    require(type(value) is dict and type(value.get('stdout')) is str and
            {k: v for k, v in value.items() if k != 'stdout'} == expected and
            type(value['exit_code']) is int and all(value[k] is False for k in ('timed_out', 'canceled', 'truncated')),
            'Unconfirmed exec')
    raw = base64.b64decode(value['stdout'], validate=True)
    require(len(raw) <= 8192 and base64.b64encode(raw).decode() == value['stdout'], 'Noncanonical output')
    return raw.decode('ascii')  # Marker and identity checks require the final LF.


def binding(ready):
    boot, epoch = ready.get('shutdown_boot_id'), ready.get('pty_agent_epoch')
    caps = ready.get('capabilities')
    require(type(caps) is list and {'exec-v1', 'shutdown-v1'} <= set(caps) and uuidstr(boot)
            and hexstr(epoch, 32), 'Guest capabilities')
    return boot, epoch


def workload(rt, h, p, log, prior, current):
    boot, epoch = current
    expected = boot + '\n' + p['guest_agent_sha256'] + '  /usr/local/bin/guest-agent\n'
    require(rt.script('cat /proc/sys/kernel/random/boot_id; sha256sum /usr/local/bin/guest-agent') == expected,
            'Guest agent or boot')
    instance, values = read_fork_identity(rt.script, binding=h['restore_identity'],
                                          source_identity=(p['source_machine_id'], p['source_hostname']))
    identity = sha(canonical([instance, values]))
    if prior is not None:
        require(boot != prior[0] and epoch != prior[1] and identity == prior[2], 'Restart identity')
    log.update(boot_sha256=sha(boot.encode()), epoch_sha256=sha(epoch.encode()), identity_sha256=identity)
    queue = ForkQueue(log)
    queue.run_id = p['challenge']
    stage_name = 'restored' if prior is None else 'reopened'
    observe_markers(rt.script, log, stage_name, run_id=queue.run_id)
    queue.observe(rt.script, stage_name, 'captured' if prior is None else 'published')
    if prior is None:
        require(binding(rt.ready()) == current, 'Changed before write')
        queue.observe(rt.script, 'updated', 'published', write=True)
    require(binding(rt.ready()) == current, 'Changed after workload')
    return boot, epoch, identity


def shutdown(rt, h, seen):
    q = dict(version=1, stop_operation_id=uuid.uuid4().hex,
             start_operation_id=h['restore_identity']['operation_id'], start_command_sha256=h['command_sha256'],
             guest_boot_id=seen[0], agent_epoch=seen[1])
    require(q['stop_operation_id'] != q['start_operation_id'], 'Stop ID')
    reply = rt.request(dict(version=1, id=q['stop_operation_id'], op='shutdown', shutdown=q))
    ack = reply.get('shutdown')
    expected = {k: v for k, v in q.items() if k != 'start_command_sha256'}
    expected.update(request_sha256=sha(canonical(q)), accepted=True, drained=True, synced=True)
    require(set(reply) == {'version', 'id', 'shutdown'} and reply['id'] == q['stop_operation_id']
            and type(reply['version']) is int and reply['version'] == 1 and type(ack) is dict and ack == expected
            and type(ack['version']) is int and all(ack[k] is True for k in ('accepted', 'drained', 'synced')),
            'Shutdown acknowledgment')
    require(rt.proc.wait(timeout=120) == 0, 'VMM exit')
    return expected['request_sha256']


def exercise(h, p, result):
    previous = seen = None
    for number in (1, 2):
        result['phase'] = 'stage'
        log = {'cycle': number}
        result['cycles'].append(log)
        require(not CANCELLED and not os.path.lexists(CGROUP) and not any(NETNS.iterdir()), 'Not exclusive')
        rt = Guest()
        pair, log['config_sha256'] = stage(rt, h, previous)
        log['before'] = [pair[name][0] for name in DISKS]
        try:
            result['phase'] = 'launch'
            rt.launch(boot=True)
            rt.own_groups()
            result['phase'] = 'ready'
            initial = binding(rt.ready())
            rt.proof()
            result['phase'] = 'workload'
            seen = workload(rt, h, p, log, seen, initial)
            rt.proof()
            log['jailed_no_nic'] = True
            result['phase'] = 'shutdown'
            log['shutdown_sha256'] = shutdown(rt, h, seen)
            result['phase'] = 'release'
        finally:
            rt.release()
        result['phase'] = 'offline'
        after = {name: check_disk(rt.jail / name, UID) for name in DISKS}
        require(all(after[name][1] == pair[name][1] for name in DISKS), 'Filesystem replaced')
        log['after'] = [after[name][0] for name in DISKS]
        log['clean_exit_and_disks'] = True
        previous = rt.jail, after


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--run-disposable', action='store_true', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin', LC_ALL='C')
    result = dict(version=1, scope='disposable_recovered_disk_boot', installed_recovery=False,
                  qualified=False, helper_executed=False, passed=False, phase='admission', cycles=[])

    def cancel(*_):
        global CANCELLED
        CANCELLED = True

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, cancel)
    lock = None
    try:
        protected(HOME, private=True)
        lock = os.open(HOME, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        regular(HOME / 'plan.json')
        p = plan(private_read(HOME / 'plan.json', 4096), args.plan_sha256)
        admit(p)
        result.update(plan_sha256=args.plan_sha256, handoff_sha256=p['handoff_sha256'], phase='pins')
        h = verified_inputs(p)
        result.update(artifacts_sha256=h['artifacts_sha256'], command_sha256=h['command_sha256'])
        WORK.mkdir(mode=0o700)
        work_id = WORK.lstat()
        exercise(h, p, result)
        result['phase'] = 'recheck'
        isolated()
        require(not CANCELLED and p == plan(private_read(HOME / 'plan.json', 4096), args.plan_sha256)
                and verified_inputs(p) == h, 'Inputs changed')
        require(shutil.rmtree.avoids_symlink_attacks and os.path.samestat(work_id, WORK.lstat())
                and not os.path.lexists(CGROUP) and not any(NETNS.iterdir()), 'Cleanup ownership')
        shutil.rmtree(WORK)
        require(not os.path.lexists(WORK), 'Scratch remains')
        result['phase'] = 'receipt'
        receipt_data = dict(result, phase='complete', passed=True, inputs_unchanged=True, cleanup_verified=True)
        with RESULT.open('xb') as receipt:
            receipt.write(canonical(receipt_data) + b'\n')
            receipt.flush()
            os.fsync(receipt.fileno())
        fsync_path(HOME)
        pin = digest(RESULT)
    except Exception:
        print(json.dumps(dict(passed=False, phase=result['phase'], cycle=len(result['cycles']))))
        return 1
    finally:
        if lock is not None:
            os.close(lock)
    print(json.dumps(dict(passed=True, cycles=2, receipt_sha256=pin)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
