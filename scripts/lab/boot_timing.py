#!/usr/bin/env python3
"""Cold versus cached jailed-boot timing for M0-11 (INS-18). Lab only.

Boots one pinned image profile in (cold, cached) pairs through the pinned
jailer/Firecracker and times each serial mark from VMM launch. Image preparation
(jail links, reflink clones, config) is timed separately and never counted as
boot. A cold sample drops the node's page cache after preparation; a cached
sample follows its cold sample with no drop. fincore residency of every boot
input is recorded just before launch, and a sample whose residency contradicts
its label is kept but marked invalid. A cached sample must find every input at
least as resident as right after the previous boot reached ready, so a kernel
the VMM reads only in part (ELF loadable segments) still counts as cached. Prints one m0-boot-timing/v1 receipt and
keeps it, with each sample's serial log, under the report directory.

Run as root on a pinned lab (lab_identity.py). See
docs/runbooks/m0-baseline-measurement-tools.md.
"""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

SCHEMA = 'm0-boot-timing/v1'
BASE = Path('/var/lib/agents-cloud')
RUNTIME = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
PINS = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
UID = 61000
MAX_PAIRS = 100
MIN_FREE = 4 * 1024**3
SERIAL_LIMIT = 2 * 1024**2
PROFILE_KEYS = {'version', 'name', 'kernel', 'initrd', 'drives', 'boot_args', 'vcpu_count', 'mem_size_mib', 'marks', 'deadline_seconds'}
NAME = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')
HEX = re.compile(r'^[0-9a-f]{64}$')
LIMITATIONS = [
    'Drops only this node\'s page cache. On a nested lab the parent host still caches the guest disk, so a cold sample there is cold for the node only (parent_cache_controlled=false).',
    'A clone drive is a fresh reflink per sample and has no page cache of its own, as on the product path; only the kernel, initrd and shared-ro drives can be cached between samples.',
    'Marks are first-seen times of complete serial literals read through a pipe; console output buffering in the guest delays them by an unmeasured amount.',
    'Not a latency SLO and not a capacity figure (D-06). Nested numbers must be re-measured on dedicated hosts (LW18).',
]


class Refusal(RuntimeError):
    pass


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def run(*args, timeout=60):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=timeout).stdout


class Host:
    """Every side effect on the node. Tests replace methods, never the logic."""
    base = BASE
    runtime = RUNTIME
    netns_root = Path('/run/netns')
    cgroup_root = Path('/sys/fs/cgroup/agents-cloud-m0')
    drop_caches_path = Path('/proc/sys/vm/drop_caches')
    trusted_uid = 0  # owner required of every pinned input
    min_free = MIN_FREE

    def identity(self):
        from lab_identity import require_lab
        return require_lab()

    def product_uuid(self):
        return Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()

    def fs_type(self, path):
        return run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(path)).strip()

    def drop_caches(self):
        os.sync()
        with open(self.drop_caches_path, 'w') as f:
            f.write('3\n')

    def residency(self, paths):
        def byte_count(value):
            # util-linux may emit decimal strings or JSON integers. In
            # particular int(False) and int(0.5) would both look cold.
            if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value):
                return int(value)
            if type(value) is int and value >= 0:
                return value
            raise RuntimeError('invalid fincore byte count')

        def unique(pairs):
            obj = dict(pairs)
            if len(obj) != len(pairs):
                raise RuntimeError('duplicate fincore field')
            return obj

        expected = {str(p): os.stat(p).st_size for p in paths}
        page = os.sysconf('SC_PAGE_SIZE')
        out = json.loads(run('fincore', '--json', '--bytes', '--output', 'RES,SIZE,FILE', *expected),
                         object_pairs_hook=unique)
        if not isinstance(out, dict) or not isinstance(out.get('fincore'), list):
            raise RuntimeError('invalid fincore report')
        rows = {}
        for row in out['fincore']:
            name = row.get('file') if isinstance(row, dict) else None
            if not isinstance(name, str) or name not in expected or name in rows:
                raise RuntimeError('unexpected or duplicate fincore input')
            res, size = byte_count(row.get('res')), byte_count(row.get('size'))
            # A resident final page can extend past the last byte of the file.
            if size != expected[name] or res > ((size + page - 1) // page) * page:
                raise RuntimeError('inconsistent fincore byte counts')
            rows[name] = (res, size)
        if rows.keys() != expected.keys():
            raise RuntimeError('fincore did not report every boot input')
        return rows

    def chown(self, path):
        os.chown(path, UID, UID)

    def reserve_cgroup(self, path):
        path.mkdir()

    def remove_cgroup(self, path):
        path.rmdir()

    def cgroup_busy(self, path):
        procs = path / 'cgroup.procs'
        return bool(procs.read_text().strip())

    def facts(self):
        cpu = {}
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            k, _, v = line.partition(':')
            k = k.strip()
            if k in ('vendor_id', 'model name', 'cpu family', 'model', 'stepping', 'microcode') and k not in cpu:
                cpu[k] = v.strip()
            if k == 'flags' and 'flags' not in cpu:
                cpu['hypervisor_flag'] = 'hypervisor' in v.split()
            if k == '' and cpu:
                break
        mem = next((line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemTotal:')), None)
        return {'hostname': socket.gethostname(), 'product_uuid': self.product_uuid(), 'kernel': os.uname().release,
                'cpu': cpu, 'mem_total_kib': int(mem) if mem else None, 'nested': bool(cpu.get('hypervisor_flag'))}


def _artifact(v, what, require_world_read, trusted_uid, extra=frozenset()):
    if not isinstance(v, dict) or not {'path', 'sha256'} <= set(v) <= {'path', 'sha256'} | extra:
        raise Refusal(what + ': unexpected keys')
    p, h = v.get('path'), v.get('sha256')
    if not isinstance(p, str) or not p.startswith('/') or '..' in Path(p).parts or not isinstance(h, str) or not HEX.fullmatch(h):
        raise Refusal(what + ': path must be absolute and sha256 64 lowercase hex')
    try:
        st = os.lstat(p)
    except OSError:
        raise Refusal(what + ': missing')
    if not stat.S_ISREG(st.st_mode):
        raise Refusal(what + ': not a regular file')
    if st.st_uid != trusted_uid or st.st_mode & 0o022:
        raise Refusal(what + ': must be root-owned and not group/world writable')
    if require_world_read and not st.st_mode & 0o004:
        raise Refusal(what + ': the VMM user must be able to read a linked input')
    return Path(p), h


def load_profile(path, trusted_uid=0):
    def unique_fields(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise Refusal('duplicate profile key')
        return obj

    try:
        raw = Path(path).read_bytes()
        prof = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
    except (OSError, ValueError):
        raise Refusal('profile unreadable or not JSON')
    if not isinstance(prof, dict) or set(prof) - PROFILE_KEYS or type(prof.get('version')) is not int or prof['version'] != 1:
        raise Refusal('profile must be a version 1 object with known keys')
    if not isinstance(prof.get('name'), str) or not NAME.fullmatch(prof['name']):
        raise Refusal('profile name invalid')
    out = {'name': prof['name']}
    out['kernel'] = _artifact(prof.get('kernel'), 'kernel', True, trusted_uid)
    out['initrd'] = _artifact(prof['initrd'], 'initrd', True, trusted_uid) if 'initrd' in prof else None
    drives = prof.get('drives')
    if not isinstance(drives, list) or not 1 <= len(drives) <= 4:
        raise Refusal('drives must list 1..4 entries')
    seen, roots, out['drives'] = set(), 0, []
    for d in drives:
        if not isinstance(d, dict) or d.get('mode') not in ('clone', 'shared-ro'):
            raise Refusal('drive mode must be clone or shared-ro')
        if not isinstance(d.get('id'), str) or not NAME.fullmatch(d['id']) or d['id'] in seen:
            raise Refusal('drive ids must be unique names')
        if 'root' in d and d['root'] is not True:
            raise Refusal('drive root must be true or absent')
        seen.add(d['id'])
        roots += bool(d.get('root'))
        p, h = _artifact(d, 'drive ' + d['id'], d['mode'] == 'shared-ro', trusted_uid, frozenset({'id', 'mode', 'root'}))
        out['drives'].append({'id': d['id'], 'path': p, 'sha256': h, 'mode': d['mode'], 'root': bool(d.get('root'))})
    if roots != 1:
        raise Refusal('exactly one root drive is required')
    if not out['drives'][0]['root']:
        raise Refusal('the root drive must be listed first')
    args = prof.get('boot_args')
    if not isinstance(args, str) or not 0 < len(args) <= 1024 or not all(32 <= ord(c) < 127 for c in args) or 'console=ttyS0' not in args.split():
        raise Refusal('boot_args must be printable ASCII with console=ttyS0')
    vcpu, mem = prof.get('vcpu_count'), prof.get('mem_size_mib')
    if type(vcpu) is not int or not 1 <= vcpu <= 8 or type(mem) is not int or not 128 <= mem <= 16384:
        raise Refusal('vcpu_count 1..8 and mem_size_mib 128..16384 required')
    marks = prof.get('marks')
    if not isinstance(marks, list) or not 1 <= len(marks) <= 8:
        raise Refusal('marks must list 1..8 [name, literal] pairs')
    names, literals = set(), set()
    for m in marks:
        if not (isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and NAME.fullmatch(m[0]) and m[0] not in names
                and isinstance(m[1], str) and m[1] not in literals and 1 <= len(m[1]) <= 64 and all(32 <= ord(c) < 127 for c in m[1])):
            raise Refusal('each mark is a unique [name, printable literal]')
        names.add(m[0])
        literals.add(m[1])
    deadline = prof.get('deadline_seconds', 60)
    if type(deadline) is not int or not 5 <= deadline <= 600:
        raise Refusal('deadline_seconds must be 5..600')
    out.update(boot_args=args, vcpu_count=vcpu, mem_size_mib=mem, marks=[tuple(m) for m in marks], deadline=deadline,
               sha256=hashlib.sha256(raw).hexdigest(), path=str(path))
    return out


def boot_inputs(prof):
    """(label, source path) of every input that can stay cached between samples."""
    items = [('kernel', prof['kernel'][0])]
    if prof['initrd']:
        items.append(('initrd', prof['initrd'][0]))
    for d in prof['drives']:
        if d['mode'] == 'shared-ro':
            items.append(('drive:' + d['id'], d['path']))
    return items


def classify(kind, observations, floor=None):
    """True when the residency observed before launch matches the label.

    Cold: every input has no resident bytes. Cached: every input has at least
    the bytes it had right after the previous boot reached ready (`floor`,
    label to bytes), and the kernel and initrd, which the VMM reads before the
    guest runs, are resident. The VMM loads only an ELF kernel's loadable
    segments, so "fully resident" would wrongly reject an unstripped kernel;
    the floor checks what a boot actually reads. A cached sample with no floor
    is never verified."""
    if kind == 'cached' and floor is None:
        return False
    for label, (res, size) in observations:
        if kind == 'cold' and res != 0:
            return False
        if kind == 'cached' and (res < floor.get(label, size) or (res == 0 and label in ('kernel', 'initrd'))):
            return False
    return True


def nearest_rank(values, p):
    v = sorted(values)
    if not v:
        return None
    return v[max(1, -(-p * len(v) // 100)) - 1]


def stats(values):
    if not values:
        return {'count': 0}
    return {'count': len(values), 'min': min(values), 'p50': nearest_rank(values, 50), 'p95': nearest_rank(values, 95), 'max': max(values)}


def summarize(samples, marks):
    out = {}
    for kind in ('cold', 'cached'):
        valid = [s for s in samples if s['kind'] == kind and s['valid']]
        out[kind] = {'valid_samples': len(valid), 'invalid_samples': sum(1 for s in samples if s['kind'] == kind and not s['valid']),
                     'prepare_seconds': stats([s['prepare_seconds'] for s in valid]),
                     'teardown_seconds': stats([s['teardown_seconds'] for s in valid]),
                     'marks_seconds': {name: stats([s['marks_seconds'][name] for s in valid]) for name, _ in marks}}
    return out


class Serial(threading.Thread):
    """Stamp the first read completing each literal on the VMM console pipe."""

    def __init__(self, stream, log, marks, t0):
        super().__init__(daemon=True)
        self.stream, self.log, self.marks, self.t0 = stream, log, marks, t0
        self.seen, self.order, self.size, self.error, self.eof = {}, [], 0, None, False
        self.ready = threading.Event()

    def run(self):
        marks = [(name, literal.encode()) for name, literal in self.marks]
        carry = max(len(literal) for _, literal in marks) - 1
        tail = b''
        end = 0
        try:
            while True:
                # The guest can leave the pipe open after a mark with no
                # trailing newline. Never wait for another byte to stamp it.
                remaining = SERIAL_LIMIT - self.size
                chunk = self.stream.read1(min(65536, remaining or 1))
                now = time.monotonic_ns()
                if not chunk:
                    self.eof = True
                    return
                if len(chunk) > remaining:
                    self.error = 'serial output exceeded 2 MiB'
                    return
                self.log.write(chunk)
                # Search across reads with at most 63 bytes of carry.
                # Absolute offsets preserve order and overlap detection.
                base = self.size - len(tail)
                self.size += len(chunk)
                window = tail + chunk
                tail = window[-carry:] if carry else b''
                found = []
                for name, literal in marks:
                    if name not in self.seen:
                        offset = window.find(literal)
                        if offset >= 0:
                            found.append((base + offset, name, len(literal)))
                for offset, name, length in sorted(found):
                    if offset < end:
                        self.error = 'overlapping serial marks'
                        return
                    end = offset + length
                    self.seen[name] = (now - self.t0) / 1e9
                    self.order.append(name)
                if self.marks[-1][0] in self.seen:
                    self.ready.set()
        except (OSError, ValueError) as exc:
            self.error = 'serial capture failed: ' + str(exc)
        finally:
            self.ready.set()


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def pin(path, stack, directory=True):
    # Hold the inode until cleanup finishes. A reused pathname is not ownership.
    fd = os.open(path, getattr(os, 'O_PATH', os.O_RDONLY) | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(os.fstat(fd).st_mode):
        raise Refusal('unexpected object type: ' + str(path))
    return fd


def check_pin(path, fd):
    if fd is None or not os.path.samestat(path.lstat(), os.fstat(fd)):
        raise Refusal('ownership changed: ' + str(path))


def sample(host, prof, run_id, run_fd, kind, report_dir, fc, jailer, into, floor=None):
    """Runs one sample and appends its record to `into` before any effect.

    `floor` is the previous sample's resident_after_ready (cached samples)."""
    index = len(into)
    sid = f'{run_id}-{index:03d}-{kind}'
    work = host.base / 'runs' / run_id / sid
    jail = work / fc.name / sid / 'root'
    cg = host.cgroup_root / sid
    rec = {'index': index, 'kind': kind, 'id': sid, 'valid': False, 'completed': False}
    into.append(rec)
    proc, reader = None, None
    ns = host.netns_root / sid
    pins = ExitStack()
    work_fd = cg_fd = ns_fd = None
    netns = 'not attempted'
    try:
        t = time.monotonic()
        check_pin(work.parent, run_fd)
        if not absent(cg) or not absent(ns):
            raise Refusal('sample cgroup or namespace already exists')
        work.mkdir(mode=0o700)
        work_fd = pin(work, pins)
        jail.mkdir(parents=True)
        os.link(prof['kernel'][0], jail / 'vmlinux')
        if prof['initrd']:
            os.link(prof['initrd'][0], jail / 'initrd')
        drives, clones = [], []
        for d in prof['drives']:
            dst = jail / (d['id'] + '.img')
            if d['mode'] == 'clone':
                run('cp', '--reflink=always', '--', str(d['path']), str(dst), timeout=120)
                os.chmod(dst, 0o600)
                host.chown(dst)
                clones.append(dst)
            else:
                os.link(d['path'], dst)
            drives.append({'drive_id': d['id'], 'path_on_host': '/' + dst.name, 'is_root_device': d['root'],
                           'is_read_only': d['mode'] == 'shared-ro'})
        boot = {'kernel_image_path': '/vmlinux', 'boot_args': prof['boot_args']}
        if prof['initrd']:
            boot['initrd_path'] = '/initrd'
        config = {'boot-source': boot, 'machine-config': {'vcpu_count': prof['vcpu_count'], 'mem_size_mib': prof['mem_size_mib']},
                  'drives': drives}
        (jail / 'config.json').write_text(json.dumps(config))
        host.chown(jail / 'config.json')
        # A timeout can follow creation. Only a successful reply establishes ownership.
        netns = 'unconfirmed'
        run('ip', 'netns', 'add', sid)
        ns_fd = pin(ns, pins, directory=False)
        netns = 'created'
        rec['prepare_seconds'] = round(time.monotonic() - t, 6)
        if kind == 'cold':
            t = time.monotonic()
            host.drop_caches()
            rec['drop_seconds'] = round(time.monotonic() - t, 6)
        expectations = boot_inputs(prof)
        watched = [p for _, p in expectations] + clones + [fc]
        res = host.residency(watched)
        labelled = expectations + [('clone:' + c.stem, c) for c in clones] + [('firecracker', fc)]
        rec['residency'] = [{'input': label, 'resident_bytes': res[str(p)][0], 'size_bytes': res[str(p)][1]} for label, p in labelled]
        rec['cache_state_verified'] = classify(kind, [(label, res[str(p)]) for label, p in expectations], floor)
        mem_max = (prof['mem_size_mib'] + 512) * 1024**2
        cmd = [str(jailer), '--id', sid, '--exec-file', str(fc), '--uid', str(UID), '--gid', str(UID),
               '--chroot-base-dir', str(work), '--netns', str(ns),
               '--cgroup-version', '2', '--parent-cgroup', host.cgroup_root.name,
               '--cgroup', f'memory.max={mem_max}', '--cgroup', f'cpu.max={prof["vcpu_count"] * 100000} 100000',
               '--cgroup', 'pids.max=64', '--', '--config-file', '/config.json', '--api-sock', '/api.socket']
        # Reserve the leaf exclusively. Never infer ownership from a jailer
        # invocation or adopt a cgroup left by another run.
        host.reserve_cgroup(cg)
        cg_fd = pin(cg, pins)
        check_pin(work.parent, run_fd)
        check_pin(work, work_fd)
        check_pin(ns, ns_fd)
        check_pin(cg, cg_fd)
        with open(report_dir / (sid + '.serial.log'), 'xb') as log:
            t0 = time.monotonic_ns()
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            reader = Serial(proc.stdout, log, prof['marks'], t0)
            reader.start()
            # Process launch consumes part of the interval measured from t0.
            remaining = prof['deadline'] - (time.monotonic_ns() - t0) / 1e9
            signalled = reader.ready.wait(max(0, remaining))
            marks = rec['marks_seconds'] = dict(reader.seen)
            rec['marks_in_order'] = list(marks) == [n for n, _ in prof['marks'] if n in marks]
            if not signalled:
                raise RuntimeError('ready mark deadline exceeded')
            if reader.error:
                raise RuntimeError(reader.error)
            if prof['marks'][-1][0] not in marks:
                raise RuntimeError('VMM exited before the ready mark' if reader.eof else 'ready mark deadline exceeded')
            if marks[prof['marks'][-1][0]] > prof['deadline']:
                raise RuntimeError('ready mark deadline exceeded')
            missing = [n for n, _ in prof['marks'] if n not in marks]
            if missing:
                raise RuntimeError('marks missing before ready: ' + ','.join(missing))
            after = host.residency([p for _, p in expectations])
            rec['resident_after_ready'] = {label: after[str(p)][0] for label, p in expectations}
            t = time.monotonic()
            proc.terminate()
            proc.wait(timeout=10)
            rec['teardown_seconds'] = round(time.monotonic() - t, 6)
            reader.join(5)
            if reader.error:
                raise RuntimeError(reader.error)
            if reader.is_alive() or not reader.eof:
                raise RuntimeError('serial capture did not drain')
        rec['completed'] = True
        rec['valid'] = rec['cache_state_verified'] and rec['marks_in_order']
    except BaseException as exc:
        rec['error'] = repr(exc)
        raise
    finally:
        errors = []
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=10)
            except Exception as exc:
                errors.append('runtime termination: ' + repr(exc))
        if reader is not None:
            reader.join(5)
        if proc is not None and proc.poll() is not None:
            proc.stdout.close()
        gone = proc is None or proc.poll() is not None
        try:
            if cg_fd is not None:
                check_pin(cg, cg_fd)
                if host.cgroup_busy(cg):
                    gone = False
                    errors.append('cgroup still has processes; retaining runtime files')
                elif gone:
                    # An empty read is only a snapshot. Removal of the same
                    # leaf must succeed before releasing any other resource.
                    check_pin(cg, cg_fd)
                    host.remove_cgroup(cg)
                    if not absent(cg):
                        raise Refusal('cgroup remains after removal')
        except Exception as exc:
            gone = False
            errors.append('cgroup cleanup unverified; retaining namespace and runtime files: ' + repr(exc))
        if gone:
            if netns == 'unconfirmed':
                errors.append('network namespace creation unconfirmed; inspect ownership before cleanup')
            for path, fd, action in (
                    (ns, ns_fd, lambda: run('ip', 'netns', 'del', sid)),
                    (work, work_fd, lambda: shutil.rmtree(work))):
                if fd is None:
                    continue
                try:
                    if path == work:
                        check_pin(work.parent, run_fd)
                    check_pin(path, fd)
                    action()
                except Exception as exc:
                    errors.append(str(path) + ': ' + repr(exc))
        try:
            check_pin(work.parent, run_fd)
            for path in (work, cg, ns):
                if not absent(path):
                    errors.append('resource remains: ' + str(path))
        except (OSError, Refusal) as exc:
            errors.append('cleanup inspection failed: ' + repr(exc))
        finally:
            pins.close()
        rec['cleanup_verified'] = gone and not errors
        if errors:
            rec['cleanup_errors'] = errors
            rec['valid'] = False
        if not rec['cleanup_verified']:
            rec['valid'] = False
    return rec


def main(argv=None, host=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--profile', required=True, type=Path, help='pinned image profile JSON (see the runbook)')
    parser.add_argument('--pairs', required=True, type=int, help=f'cold/cached pairs, 1..{MAX_PAIRS}')
    opts = parser.parse_args(argv)
    host = host or Host()
    if not __debug__:
        raise Refusal('Optimized Python disables assertions; refusing run')
    if not 1 <= opts.pairs <= MAX_PAIRS:
        raise Refusal(f'--pairs must be 1..{MAX_PAIRS}')
    host.identity()
    if host.fs_type(host.base) != 'xfs':
        raise Refusal('expected the project XFS mount (reflink clones)')
    if shutil.disk_usage(host.base).free < host.min_free:
        raise Refusal('less than 4 GiB free; refusing run')
    for d in ('reports', 'runs'):
        if not (host.base / d).is_dir() or (host.base / d).is_symlink():
            raise Refusal(f'{host.base / d} must be a prepared directory')
    if not host.cgroup_root.is_dir() or host.cgroup_root.is_symlink():
        raise Refusal('project cgroup parent missing')
    with open(host.base / 'boot-timing.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refusal('another boot timing run holds the lock')
        return locked(opts, host)


def locked(opts, host):
    fc, jailer = host.runtime / 'firecracker-v1.16.0-x86_64', host.runtime / 'jailer-v1.16.0-x86_64'
    for name, want in PINS.items():
        if digest(host.runtime / name) != want:
            raise Refusal('runtime checksum mismatch: ' + name)
    prof = load_profile(opts.profile, host.trusted_uid)
    for label, (p, want) in [('kernel', prof['kernel'])] + ([('initrd', prof['initrd'])] if prof['initrd'] else []) + \
            [('drive ' + d['id'], (d['path'], d['sha256'])) for d in prof['drives']]:
        if os.stat(p).st_dev != os.stat(host.base).st_dev:
            raise Refusal(label + ' must be on the project mount (links and reflinks)')
        if digest(p) != want:
            raise Refusal(label + ' checksum mismatch')
    run_id = 'bt-' + secrets.token_hex(6)
    report_dir = host.base / 'reports' / run_id
    report_dir.mkdir(mode=0o700)
    facts = host.facts()
    # Both original lab machines are nested even when CPUID hides that fact.
    if facts['hostname'] in ('agents-cloud-m0-01', 'agents-cloud-m0-02'):
        facts['nested'] = True
    receipt = {'schema': SCHEMA, 'run_id': run_id, 'passed': False, 'tool_sha256': digest(__file__),
               'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
               'host': facts, 'parent_cache_controlled': False,
               'runtime': PINS, 'profile': {'name': prof['name'], 'path': prof['path'], 'sha256': prof['sha256'],
               'kernel_sha256': prof['kernel'][1], 'initrd_sha256': prof['initrd'][1] if prof['initrd'] else None,
               'drives': [{'id': d['id'], 'mode': d['mode'], 'root': d['root'], 'sha256': d['sha256']} for d in prof['drives']],
               'boot_args': prof['boot_args'], 'vcpu_count': prof['vcpu_count'], 'mem_size_mib': prof['mem_size_mib'],
               'marks': [list(m) for m in prof['marks']], 'deadline_seconds': prof['deadline']},
               'pairs_requested': opts.pairs, 'order': 'cold then cached, per pair', 'samples': [], 'limitations': LIMITATIONS}

    def interrupted(signum, frame):
        raise RuntimeError('interrupted; cleaning scoped resources')
    run_dir = host.base / 'runs' / run_id
    run_fd = None
    pins = ExitStack()
    old = signal.signal(signal.SIGTERM, interrupted)
    try:
        run_dir.mkdir(mode=0o700)
        run_fd = pin(run_dir, pins)
        for pair in range(opts.pairs):
            for kind in ('cold', 'cached'):
                floor = receipt['samples'][-1].get('resident_after_ready') if kind == 'cached' else None
                result = sample(host, prof, run_id, run_fd, kind, report_dir, fc, jailer, receipt['samples'], floor)
                if not result['cleanup_verified']:
                    receipt['error'] = 'sample cleanup unverified: ' + result['id']
                    return 1
        receipt['passed'] = len(receipt['samples']) == 2 * opts.pairs and all(s['valid'] for s in receipt['samples'])
    except BaseException as exc:
        receipt['error'] = repr(exc)
        raise
    finally:
        signal.signal(signal.SIGTERM, old)
        try:
            check_pin(run_dir, run_fd)
            run_dir.rmdir()
            if not absent(run_dir):
                raise Refusal('run directory remains')
            receipt['cleanup_verified'] = all(s.get('cleanup_verified') for s in receipt['samples'])
        except (OSError, Refusal) as exc:
            receipt['cleanup_verified'] = receipt['passed'] = False
            receipt['cleanup_error'] = repr(exc)
        finally:
            pins.close()
        receipt['finished_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        receipt['summary'] = summarize(receipt['samples'], prof['marks'])
        text = json.dumps(receipt, indent=2, sort_keys=True) + '\n'
        (report_dir / 'receipt.json').write_text(text)
        print(text, end='', flush=True)
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Refusal as exc:
        print('boot_timing: refused: ' + str(exc), file=sys.stderr)
        sys.exit(2)
