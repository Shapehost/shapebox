"""Read-only Linux observer for an authorized, supervised v2 decoder drill.

Call from outside the service cgroup. The driver supplies validated product
records at synchronous response boundaries. No grants or request bodies.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import hashlib
import json
import os
import re
import select
import stat
import time

from node_memory_pressure import CG, LEAF, check_mounts, process, protected_directory, read
from publication_crash_fixture import node_executable
from publication_decoder_evidence import (SELECTOR, canonical, check_write, compare_decoder,
                                          number, require, reviewed_import, unique)


def _counter(raw):
    require(re.fullmatch(r'(?:0|[1-9][0-9]{0,19})', raw) and int(raw) < 2**64,
            'invalid kernel counter')
    return int(raw)


def _events(raw):
    counters = {}
    for line in raw.removesuffix('\n').split('\n'):
        name, value = line.split(' ')
        require(re.fullmatch('[a-z][a-z0-9_]*', name) and name not in counters,
                'invalid memory event')
        counters[name] = _counter(value)
    require({'low', 'high', 'max', 'oom', 'oom_kill'} <= counters.keys(),
            'missing memory event')
    return counters


def _fd_mount(fd):
    raw = read(f'/proc/self/fdinfo/{fd}', 4096)
    ids = [line for line in raw.split('\n') if line.startswith('mnt_id:')]
    require(len(ids) == 1 and re.fullmatch(r'mnt_id:\t[1-9][0-9]*', ids[0]),
            'invalid descriptor mount ID')
    return _counter(ids[0].split('\t')[1])


def _leaf_read(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'unexpected cgroup entry')
        # A transient bind can disappear from mountinfo while its fd stays open.
        require(_fd_mount(fd) == _fd_mount(directory), 'unexpected cgroup entry mount')
        raw = bytearray()
        while len(raw) <= 4096:
            block = os.read(fd, 4097 - len(raw))
            if not block:
                require(raw.endswith(b'\n'), 'incomplete cgroup observation')
                return raw.decode('ascii')
            raw.extend(block)
        raise ValueError('oversized cgroup observation')
    finally:
        os.close(fd)


def _stamp(st):
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
            and st.st_mode & 0o111 and st.st_size > 0, 'untrusted node executable')
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns


def _open_node(stack, digest):
    path = node_executable(digest)
    protected_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    expected = _stamp(os.fstat(fd))
    h = hashlib.sha256()
    remaining = expected[2]
    while remaining:
        block = os.read(fd, min(remaining, 1 << 20))
        require(block, 'short node executable')
        h.update(block)
        remaining -= len(block)
    require(not os.read(fd, 1) and h.hexdigest() == digest, 'node executable digest')
    return path, fd, expected


def _mounts():
    raw = read('/proc/self/mountinfo')
    check_mounts(raw)
    mount_id = 0
    for line in raw.splitlines():
        fields = line.split(' ')
        target = fields[4]
        if target == '/sys/fs/cgroup':
            require(fields[3] == '/', 'unexpected cgroup root')
            mount_id = _counter(fields[0])
        elif target.startswith('/sys/fs/cgroup/'):
            service = '/sys/fs/cgroup' + CG
            require(not (service == target or service.startswith(target + '/')
                         or target.startswith(service + '/')), 'overlaid service cgroup')
    require(mount_id > 0, 'invalid cgroup mount ID')
    return mount_id


def _identity(directory, node, watcher):
    path, fd, expected = node
    require(_mounts() == _fd_mount(directory), 'service cgroup mount changed')
    own = read('/proc/self/cgroup').removesuffix('\n')
    require(own.startswith('0::/') and '\n' not in own and own != '0::' + CG
            and not own.startswith('0::' + CG + '/'), 'observer inside node service')
    st = os.fstat(directory)
    require(protected_directory(LEAF) == [st.st_dev, st.st_ino], 'service cgroup replaced')
    with os.scandir(directory) as entries:
        require(not any(entry.is_dir(follow_symlinks=False) for entry in entries),
                'unexpected node subgroup')
    pid = _counter(_leaf_read(directory, 'cgroup.procs').removesuffix('\n'))
    require(pid > 1, 'invalid node pid')
    current = process(pid, path)
    require(current['state'] in ('R', 'S', 'D') and not watcher.poll(0), 'node exited or stopped')
    require(_stamp(path.lstat()) == expected == _stamp(os.fstat(fd)), 'node executable changed')
    return dict(pid=pid, start_ticks=_counter(current['start_ticks']),
                boot_id=read('/proc/sys/kernel/random/boot_id', 64).removesuffix('\n'),
                cgroup=CG, cgroup_device=st.st_dev, cgroup_inode=st.st_ino)


def _memory(directory):
    before = _events(_leaf_read(directory, 'memory.events.local'))
    sample = {name: _counter(_leaf_read(directory, name).removesuffix('\n'))
              for name in ('memory.current', 'memory.peak', 'memory.max', 'memory.swap.max')}
    require(_events(_leaf_read(directory, 'memory.events.local')) == before,
            'memory event during observation')
    sample['memory.events.local'] = before
    return sample


@contextmanager
def decoder_window(*, pins, command):
    """Yield a single-use collector. Call record at each handoff, then finish."""
    pins, command = deepcopy(pins), deepcopy(command)
    require(hashlib.sha256(canonical(command)).hexdigest() == pins['command_sha256']
            and command['version'] == 4 and command['action'] == 'machine.restore.publication'
            and canonical(command['publication_restore']['publication_format']) == canonical(SELECTOR)
            and command['publication_restore']['publication_manifest_sha256'] == pins['publication_manifest_sha256']
            and command['node_id'] == pins['node_id']
            and command['node_generation_sha256'] == pins['node_generation_sha256'],
            'unreviewed restore')
    raw = pins['policy_json']
    require(hashlib.sha256(raw).hexdigest() == pins['resource_policy_sha256'], 'policy pin')
    policy = json.loads(raw, object_pairs_hook=unique)['node']
    require(number(policy['transfer_slots']) == 1 and number(policy['swap_max_bytes']) == 0,
            'node policy')
    limit = number(policy['memory_max_bytes'], 1)
    with ExitStack() as stack:
        _mounts()
        node = _open_node(stack, pins['node_executable_sha256'])
        directory = os.open(LEAF, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        watcher = select.poll()
        initial = _identity(directory, node, watcher)
        pidfd = os.pidfd_open(initial['pid'])
        stack.callback(os.close, pidfd)
        watcher.register(pidfd, select.POLLIN)

        previous = None

        def sample():
            nonlocal previous
            require(_identity(directory, node, watcher) == initial, 'changed node identity')
            reading = _memory(directory)
            tick = time.monotonic_ns()
            require(_identity(directory, node, watcher) == initial, 'changed node identity')
            require(reading['memory.max'] == limit and reading['memory.swap.max'] == 0
                    and 0 < reading['memory.current'] <= reading['memory.peak'] <= limit,
                    'service memory interval')
            if previous is not None:
                require(tick > previous['monotonic_ns'] and
                        reading['memory.peak'] >= previous['memory.peak'],
                        'service memory interval')
                require(reading['memory.events.local'] == previous['memory.events.local'],
                        'memory event drift')
            previous = dict(initial, monotonic_ns=tick, **reading)
            return previous

        sample()  # Check the effective limits and event baseline before ready.
        window = _Window(pins, command, sample)
        stack.callback(window.close)
        yield window


class _Window:
    def __init__(self, pins, command, sample):
        self._pins = pins
        self._command = command
        self._sample = sample
        self._rows = []

    def close(self):
        self._sample = None

    def record(self, boundary, receipt):
        sample = self._sample
        self.close()  # A missed or invalid handoff cannot be retried.
        require(sample and len(self._rows) < 3 and
                boundary == ('begin', 'write', 'seal')[len(self._rows)], 'unexpected boundary')
        field = 'ack' if boundary == 'write' else 'status'
        require(receipt['command_sha256'] == self._pins['command_sha256'], 'wrong command')
        if field == 'status':
            require(receipt['state'] == ('receiving' if boundary == 'begin' else 'prepared'),
                    'wrong import state')
        row = sample()
        row.update({k: self._pins[k] for k in ('node_id', 'node_generation_sha256',
                    'node_executable_sha256', 'resource_policy_sha256', 'command_sha256')})
        row.update(boundary=boundary, operation_id=self._command['operation_id'])
        row[field] = deepcopy(receipt)
        self._rows.append(row)
        self._sample = sample

    def finish(self, *, release, manifest, journal):
        sample = self._sample
        ready = sample and len(self._rows) == 3
        self.close()
        require(ready, 'incomplete observation')
        # Recheck the live service after journal readback. The reported
        # peak still ends at Seal, before journal persistence.
        sample()
        return compare_decoder(pins=self._pins, command=self._command, samples=self._rows,
                               release=release, manifest=manifest, journal=journal)


def supervise_decoder(*, pins, command, release, manifest, incoming, outgoing, read_journal):
    """Use private binary streams with a caller-enforced deadline and a trusted journal reader.

    The sender waits for ready, then for a matching response after every receipt.
    Close the sending end only after the prepared journal has been committed.
    """
    pins, command, release = deepcopy((pins, command, release))
    m, prepared = reviewed_import(pins, release, manifest, command)

    def reply(name):
        line = (name + ' ' + pins['command_sha256'] + '\n').encode('ascii')
        require(outgoing.write(line) == len(line), 'short observer reply')
        outgoing.flush()

    with decoder_window(pins=pins, command=command) as window:
        reply('ready')
        for boundary in ('begin', 'write', 'seal'):
            raw = incoming.readline(65537)
            require(len(raw) <= 65536 and raw.endswith(b'\n'), 'incomplete or oversized receipt')
            record = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
            require(isinstance(record, dict) and record.keys() == {'boundary', 'receipt'}
                    and record['boundary'] == boundary, 'unexpected receipt')
            receipt = record['receipt']
            if boundary == 'write':
                try:
                    check_write(m, pins['command_sha256'], receipt)
                except (KeyError, TypeError, IndexError) as exc:
                    raise ValueError('invalid write receipt') from exc
            else:
                expected = dict(prepared, state='receiving') if boundary == 'begin' else prepared
                require(canonical(receipt) == canonical(expected), 'helper status')
            window.record(boundary, receipt)
            reply(boundary)
        require(incoming.read(1) == b'', 'extra decoder receipt')
        return window.finish(release=release, manifest=manifest, journal=read_journal())
