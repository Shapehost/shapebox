"""Owned helper-namespace mount-boundary fault; production binaries stay intact."""
import concurrent.futures
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import time

from checkpoint_ack_fixture import process_identity, read_private
from managed_checkpoint_fixture import check
from prelaunch_refusal_fixture import call


def file_pin(path):
    p = Path(path)
    s = p.lstat()
    check(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == 0 and not s.st_mode & 0o022, 'Fault artifact is not a protected root-owned regular file')
    with p.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return (s.st_dev, s.st_ino, s.st_size, s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode), digest)


def mount_rows(raw):
    result = []
    # Only LF and ASCII space delimit kernel records and fields.
    for line in raw.removesuffix('\n').split('\n'):
        fields = line.split(' ')
        check('-' in fields and len(fields) >= 10, 'Invalid mount inventory')
        separator = fields.index('-')
        check(separator >= 6 and len(fields) >= separator + 4 and '' not in fields
              and fields[4].startswith('/'), 'Invalid mount inventory')
        result.append({'id': int(fields[0]), 'path': fields[4], 'shared': any(x.startswith('shared:') for x in fields[6:separator])})
    return result


def claim_command_digest(raw, command):
    # writeExclusive stores Go json.Marshal bytes without a trailing newline.
    # Do not reserialize a Python dictionary: JSON field order is hash input.
    check(0 < len(raw) <= 65536 and json.loads(raw) == command,
          'Protected claim bytes differ from admitted command')
    return hashlib.sha256(b'agents-cloud/checkpoint-cold-recovery-command/v1\0' + raw).hexdigest()


def wait_root_allocation(journal, deadline):
    # Both source disks are already pinned when the root receipt is written.
    # An exclusive writer can expose an empty or partial record before close.
    while time.monotonic() < deadline:
        try:
            return read_private(journal / 'root.ext4.created.json')
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(.002)
    raise RuntimeError('Root allocation did not arrive before the fault deadline')


def verify_root_boundary(target, command, digest, allocation):
    operation = command['identity']['operation_id']
    journal = target / 'checkpoint-cold-recovery'
    jail = target / 'persistent-disks' / operation / 'jails/firecracker' / operation / 'root'
    check(target.name == operation and allocation == read_private(journal / 'root.ext4.created.json')
          and allocation['version'] == 1 and allocation['command_sha256'] == digest
          and allocation['name'] == 'root.ext4'
          and allocation['artifact'] == command['abort']['command']['resume']['manifest']['artifacts']['root'],
          'Cold root allocation does not match the admitted command')
    info = (jail / 'root.ext4').lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
          and allocation['object'] == {'device': info.st_dev, 'inode': info.st_ino},
          'Cold root allocation identity changed')
    for path in (journal / 'data.ext4.create.json', journal / 'data.ext4.created.json',
                 jail / 'data.ext4', journal / 'prepared.json', journal / 'launch.json',
                 journal / 'completed.json', target / 'persistent' / (operation + '.intent.json'),
                 target / 'persistent-ownership' / (operation + '.prepared.json'),
                 target / 'persistent-ownership' / (operation + '.launched.json')):
        check(not path.exists() and not path.is_symlink(), 'Fault missed partial root boundary')


class PinnedProcess:
    def __init__(self, unit):
        self.identity = process_identity(int(call('systemctl', 'show', unit, '--property=MainPID', '--value').strip()))
        self.pid = self.identity['pid']
        self.fd = os.pidfd_open(self.pid)
        self.stopped = False
        self.verify()

    def verify(self):
        check(process_identity(self.pid) == self.identity, 'Owned process incarnation changed')

    def pause(self):
        self.verify()
        signal.pidfd_send_signal(self.fd, signal.SIGSTOP)
        self.stopped = True
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            self.verify()
            if Path('/proc', str(self.pid), 'stat').read_text().rsplit(')', 1)[1].split()[0] == 'T':
                return
            time.sleep(.005)
        raise RuntimeError('Owned process did not stop')

    def resume(self):
        if self.stopped:
            signal.pidfd_send_signal(self.fd, signal.SIGCONT)
            self.stopped = False

    def close(self):
        try:
            self.resume()
        finally:
            os.close(self.fd)


class PrivatePreparationFault:
    def __init__(self, work, source_data, progress):
        self.work, self.source = Path(work), Path(source_data)
        self.progress = progress
        self.directory = Path('/etc/systemd/system/agents-cloud-helper.service.d')
        self.dropin = self.directory / '90-owned-cold-disposal-namespace.conf'
        self.fault = self.work / 'cold-disposal-fault-data'
        self.original = file_pin(self.source)
        self.created = self.mounted = self.joined = False
        self.mount_id = None
        self.dropin_pin = self.fault_pin = None
        self.helper = None
        self.nsfd = None
        self.pool = None
        self.future = None

    def setup(self):
        plan = read_private(self.work / 'apply-plan.json')
        for name, key in [('agents-cloud-helper.service', 'helper_unit'), ('agents-cloud-node.service', 'node_unit')]:
            check(Path('/etc/systemd/system', name).read_text() == plan[key], 'Owned service differs from plan')
        check(not self.directory.exists() and not self.directory.is_symlink(), 'Foreign helper override exists')
        self.directory.mkdir(mode=0o755)
        self.created = True
        self.progress['owned_namespace_directory_created'] = True
        with self.dropin.open('x') as stream:
            stream.write('[Service]\nPrivateMounts=yes\n')
        self.dropin.chmod(0o644)
        self.dropin_pin = file_pin(self.dropin)
        self.created = True
        call('systemctl', 'daemon-reload')
        call('systemctl', 'restart', 'agents-cloud-helper.service', 'agents-cloud-node.service')
        self.helper = PinnedProcess('agents-cloud-helper.service')
        self.nsfd = os.open('/proc/' + str(self.helper.pid) + '/ns/mnt', os.O_RDONLY)
        self.namespace = os.fstat(self.nsfd).st_ino
        check(self.namespace != os.stat('/proc/self/ns/mnt').st_ino and self.namespace != os.stat('/proc/1/ns/mnt').st_ino, 'Helper mount namespace is not isolated')
        rows = self.inventory()
        covering = [r for r in rows if self.source == Path(r['path']) or Path(r['path']) in self.source.parents]
        check(bool(covering), 'No covering mount for owned source')
        cover = max(covering, key=lambda r: len(r['path']))
        check(sum(r['path'] == cover['path'] for r in rows) == 1, 'Ambiguous covering mount')
        if cover['shared']:
            self.ns_command('mount', '--make-private', cover['path'])
        rows = self.inventory()
        check(any(r['id'] == cover['id'] and not r['shared'] for r in rows), 'Fault mount would propagate outside helper')
        check(not any(r['path'] == str(self.source) for r in rows), 'Source already has an exact mount')
        with self.fault.open('xb') as stream:
            self.fault.chmod(0o600)
            stream.write(b'owned cold preparation mount-boundary fault\n')
        self.fault_pin = file_pin(self.fault)
        self.progress.update(helper_private_namespace=self.namespace, helper_identity=self.helper.identity, original_source_pin=self.original, injection='helper-only data mount boundary after source verification; expected EXDEV, not RAM corruption')

    def inventory(self):
        self.helper.verify()
        check(os.stat('/proc/' + str(self.helper.pid) + '/ns/mnt').st_ino == self.namespace, 'Helper namespace changed')
        return mount_rows(Path('/proc', str(self.helper.pid), 'mountinfo').read_bytes().decode())

    def ns_command(self, *args):
        self.helper.verify()
        done = subprocess.run(['nsenter', '--mount=/proc/self/fd/' + str(self.nsfd), '--', *map(str, args)], pass_fds=(self.nsfd,), capture_output=True, timeout=10)
        check(done.returncode == 0, 'Owned private mount operation failed')

    def helper_source_pin(self):
        self.helper.verify()
        return file_pin(Path('/proc', str(self.helper.pid), 'root') / self.source.relative_to('/'))

    def arm(self, claim, cold_command, target):
        claim, target = Path(claim), Path(target)
        check(not claim.exists() and not claim.is_symlink(), 'Cold claim already exists before fault arm')
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        check(fd >= 0, 'Cannot create bounded fault watcher')
        watch = libc.inotify_add_watch(fd, os.fsencode(claim.parent), 0x00000008)
        if watch < 0:
            os.close(fd)
            raise RuntimeError('Cannot watch exact source claim directory')
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.future = self.pool.submit(self._watch, fd, claim, cold_command, target)

    def _watch(self, fd, claim, cold_command, target):
        deadline = time.monotonic() + 45
        try:
            while time.monotonic() < deadline:
                if not select.select([fd], [], [], max(.001, min(1, deadline - time.monotonic())))[0]:
                    continue
                raw = os.read(fd, 65536)
                offset = 0
                while offset < len(raw):
                    _, mask, _, length = struct.unpack_from('iIII', raw, offset)
                    offset += 16
                    name = raw[offset:offset + length].split(b'\0', 1)[0].decode()
                    offset += length
                    check(not mask & 0x00004000, 'Fault watcher overflowed')
                    if name != claim.name or not mask & 0x00000008:
                        continue
                    check(read_private(claim) == cold_command, 'Closed claim does not match admitted cold command')
                    claim_pin = file_pin(claim)
                    allocation = wait_root_allocation(target / 'checkpoint-cold-recovery', deadline)
                    try:
                        self.helper.pause()
                        self.claim_sha256 = claim_command_digest(claim.read_bytes(), cold_command)
                        check(file_pin(claim) == claim_pin, 'Protected claim changed during digest read')
                        verify_root_boundary(target, cold_command, self.claim_sha256, allocation)
                        check(file_pin(self.source) == self.original and file_pin(self.fault) == self.fault_pin, 'Fault inputs changed')
                        self.ns_command('mount', '--bind', self.fault, self.source)
                        self.mounted = True
                        self.pin_private_fault_mount()
                        self.progress.update(closed_claim_verified=True, root_allocation_verified=True, fault_mount_id=self.mount_id, host_source_unchanged_during_fault=True)
                    finally:
                        self.helper.resume()
                    return
            raise RuntimeError('Cold claim fault boundary did not arrive')
        finally:
            os.close(fd)

    def pin_private_fault_mount(self):
        rows = [r for r in self.inventory() if r['path'] == str(self.source)]
        check(len(rows) == 1, 'Fault mount inventory is ambiguous')
        self.mount_id = rows[0]['id']
        self.progress['fault_mount_id'] = self.mount_id
        check(self.helper_source_pin() == self.fault_pin and file_pin(self.source) == self.original,
              'Fault escaped helper namespace')
        # A bind of a shared source can remain shared even beneath a private
        # destination mount. Change only the exact newly pinned leaf mount.
        self.ns_command('mount', '--make-private', self.source)
        rows = [r for r in self.inventory() if r['path'] == str(self.source)]
        check(len(rows) == 1 and rows[0]['id'] == self.mount_id and not rows[0]['shared'],
              'Private fault mount identity differs')
        check(self.helper_source_pin() == self.fault_pin and file_pin(self.source) == self.original,
              'Fault views changed while setting private propagation')

    def join_call(self, cold_command):
        self.future.result(timeout=50)
        self.helper.verify()
        # This read-only handler takes the same fleet mutex as cold preparation.
        # It therefore joins that call before the private fault is removed.
        code = '''import http.client,json,os,socket,sys
q=json.load(sys.stdin)
os.setgroups([]);os.setgid(61002);os.setuid(61002)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(60);s.connect('/run/agents-cloud-helper/helper.sock')
c=http.client.HTTPConnection('localhost');c.sock=s
c.request('POST','/v1/linux-runtime/checkpoint/cold-lookup',json.dumps({'command':q}),{'Content-Type':'application/json'})
r=c.getresponse();b=r.read((512<<10)+1)
assert r.status==200 and len(b)<=512<<10
print(b.decode())
'''
        done = subprocess.run([sys.executable, '-c', code], input=json.dumps(cold_command), capture_output=True, text=True, timeout=65)
        check(done.returncode == 0, 'Read-only cold-call join failed')
        result = json.loads(done.stdout)
        digest = self.claim_sha256
        check(result.get('version') == 1 and result.get('command_sha256') == digest and result.get('found') is False and not result.get('result'), 'Cold lookup did not prove a joined incomplete call')
        self.helper.verify()
        self.joined = True
        self.progress.update(cold_call_joined=True, cold_lookup=result)
        self.restore_mount()

    def restore_mount(self):
        if self.mounted:
            check(self.joined, 'Cold call unresolved; retain private fault for inspection')
            rows = [r for r in self.inventory() if r['path'] == str(self.source)]
            check(len(rows) == 1 and rows[0]['id'] == self.mount_id and self.helper_source_pin() == self.fault_pin and file_pin(self.fault) == self.fault_pin, 'Private fault mount changed; preserve it')
            self.ns_command('umount', self.source)
            self.mounted = False
            check(not any(r['path'] == str(self.source) for r in self.inventory()), 'Private fault mount remains')
            check(file_pin(self.source) == self.original and self.helper_source_pin() == self.original, 'Original source view not restored')
            self.progress.update(private_fault_removed=True, source_views_restored=True)

    def close(self):
        if self.pool is not None:
            self.pool.shutdown(wait=True)
        if self.helper is not None:
            self.helper.resume()
        self.restore_mount()
        if self.created:
            check(self.dropin_pin is not None and file_pin(self.dropin) == self.dropin_pin, 'Owned namespace override incomplete or changed; preserving it')
            self.dropin.unlink()
            self.directory.rmdir()
            call('systemctl', 'daemon-reload')
            self.created = False
        if self.fault.exists() or self.fault.is_symlink():
            check(self.fault_pin is not None and file_pin(self.fault) == self.fault_pin, 'Owned fault file incomplete or changed; preserving it')
            self.fault.unlink()
        if self.nsfd is not None:
            os.close(self.nsfd)
        if self.helper is not None:
            self.helper.close()
        self.progress['namespace_configuration_restored'] = True
