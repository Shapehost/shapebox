"""Offline pending enrollment staging. No CLI, issuer, installer or live caller.

The caller supplies an independently verified pending attempt. Its review pin
binds the approved installation, host, boot and runtime trust. Provision an
independent random 32-byte MAC key out of band and require exclusive writers,
a durable private journal directory retained across attempts, and a private
empty scratch directory. Use disposable synthetic inputs only until reviewed.

Entering the context authenticates and temporarily publishes ticket.pending.
Leaving it removes only the still-open verified inode. Never consume the file
as an installer credential. No journal outcome attests to issuer consumption.
After interruption or any ambiguity, stop and reconcile with the issuer.
Do not reset the journal, retry or unlink by name during recovery.
"""
from contextlib import contextmanager, ExitStack
import fcntl
import hmac
import os
import re
import select
import stat
import struct
import sys
import time

from release_n_stage import check_file, private_directory, require, same_name, temporary
from release_n_ticket_fixture import Attempt, empty

_HEADER = struct.Struct('!8s32s16s16sQQ')
FRAME_SIZE = _HEADER.size + 32
_PENDING = 'ticket.pending'
_LOG = 'attempt.log'


def _platform_uid():
    require(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root required')
    return 0


def _header(attempt):
    require(type(attempt) is Attempt and attempt.state == 'pending', 'inactive attempt')
    for value, length in ((attempt.review_sha256, 64), (attempt.reserved_node_id, 32),
                          (attempt.ticket_id, 32)):
        require(type(value) is str and len(value) == length and re.fullmatch('[0-9a-f]+', value),
                'invalid binding')
    start, end = attempt.issued_at, attempt.expires_at
    require(type(start) is int and type(end) is int and 0 < start < end < 2**64
            and 60 <= end - start <= 3600 and start <= time.time() < end, 'inactive attempt')
    return _HEADER.pack(b'SBX-PND1', bytes.fromhex(attempt.review_sha256),
                        bytes.fromhex(attempt.reserved_node_id), bytes.fromhex(attempt.ticket_id),
                        start, end)


def seal(attempt, payload, key):
    """Build the private completion frame for an offline sender. Never persist it."""
    require(isinstance(key, (bytes, bytearray)) and len(key) == 32, 'invalid key')
    # Canonical unpadded base64url for 32 bytes has two zero low bits at the end.
    require(isinstance(payload, (bytes, bytearray)) and len(payload) == 43
            and re.fullmatch(rb'[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]', payload), 'invalid frame')
    header = _header(attempt)
    mac = hmac.new(key, header, 'sha256')
    mac.update(payload)
    return header + mac.digest()


def _remaining(deadline):
    left = deadline - time.monotonic()
    require(left > 0, 'handoff timed out')
    return left


def _clear(buf):
    buf[:] = bytes(len(buf))


def read_pipe(fd, size, deadline):
    """Read one bounded frame through EOF. Caller owns the pipe and returned buffer."""
    require(type(size) is int and size in (32, 43, FRAME_SIZE), 'invalid frame size')
    info = os.fstat(fd)
    require(stat.S_ISFIFO(info.st_mode) and info.st_uid == os.geteuid()
            and not os.get_inheritable(fd) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and ((sys.platform == 'darwin' and info.st_nlink == 0) or
                 (sys.platform == 'linux' and os.readlink(f'/proc/self/fd/{fd}') == f'pipe:[{info.st_ino}]')),
            'private input required')
    buf = bytearray(size + 1)
    used = 0
    try:
        while used <= size:
            require(select.select([fd], [], [], _remaining(deadline))[0], 'handoff timed out')
            count = os.readv(fd, [memoryview(buf)[used:]])
            if not count:
                break
            used += count
        _remaining(deadline)
        require(used == size, 'invalid frame')
        buf.pop()
        return buf
    except BaseException:
        _clear(buf)
        raise


def _write(fd, data):
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        require(0 < count <= len(view), 'incomplete write')
        view = view[count:]
    os.fsync(fd)


def _identity(path, fd, uid):
    with private_directory(path, uid) as current:
        require(os.path.samestat(os.fstat(fd), os.fstat(current)), 'directory changed')


def _entries(directory, expected):
    remaining = set(expected)
    with os.scandir(directory) as entries:
        for entry in entries:
            require(entry.name in remaining, 'directory changed')
            remaining.remove(entry.name)
    require(not remaining, 'directory changed')


def _verify(fd, uid, links, payload):
    check_file(fd, uid, 43, links)
    copy = bytearray(43)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        require(os.readv(fd, [copy]) == 43 and hmac.compare_digest(copy, payload), 'readback failed')
    finally:
        _clear(copy)


@contextmanager
def stage_pending(directory, journal, attempt, ticket_fd, frame_fd, key_fd, *, timeout=5):
    """Stage within an exclusive offline scope. All three input FDs remain caller-owned."""
    uid = _platform_uid()
    require(type(timeout) in (float, int) and 0 < timeout <= 30, 'invalid deadline')
    deadline = time.monotonic() + timeout
    _header(attempt)
    with ExitStack() as stack:
        target = stack.enter_context(private_directory(directory, uid))
        logdir = stack.enter_context(private_directory(journal, uid))
        require(not os.path.samestat(os.fstat(target), os.fstat(logdir))
                and empty(target) and empty(logdir), 'occupied or reused directory')

        def receive(fd, size):
            buf = read_pipe(fd, size, deadline)
            stack.callback(_clear, buf)
            return buf

        payload = receive(ticket_fd, 43)
        frame = receive(frame_fd, FRAME_SIZE)
        key = receive(key_fd, 32)
        require(hmac.compare_digest(seal(attempt, payload, key), frame), 'authentication failed')
        _clear(key)
        _clear(frame)
        _identity(directory, target, uid)
        _identity(journal, logdir, uid)
        require(empty(target) and empty(logdir), 'directory changed')
        log = os.open(_LOG, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY | os.O_APPEND,
                      0o600, dir_fd=logdir)
        stack.callback(os.close, log)
        length = 0

        def record(line):
            nonlocal length
            _identity(journal, logdir, uid)
            _entries(logdir, {_LOG})
            same_name(logdir, _LOG, log)
            check_file(log, uid, length, 1)
            _write(log, line)
            length += len(line)
            check_file(log, uid, length, 1)
            same_name(logdir, _LOG, log)
            os.fsync(logdir)

        record(b'v1 ' + attempt.ticket_id.encode('ascii') + b' prepared\n')
        # Sync removal of both the published name and any fixture temporary
        # even when the consumer or journal interrupts the handoff.
        with ExitStack() as publication:
            publication.callback(os.fsync, target)
            fd, name = publication.enter_context(temporary(target))
            links = int(name is not None)
            check_file(fd, uid, 0, links)
            _write(fd, payload)
            _verify(fd, uid, links, payload)
            _identity(directory, target, uid)
            _header(attempt)
            _remaining(deadline)
            expected = set() if name is None else {name}
            _entries(target, expected)
            if name is None:
                os.link(f'/proc/self/fd/{fd}', _PENDING, dst_dir_fd=target, follow_symlinks=True)
            else:
                # macOS named temporaries are enabled only by the synthetic test harness.
                same_name(target, name, fd)
                os.link(name, _PENDING, src_dir_fd=target, dst_dir_fd=target, follow_symlinks=False)
            try:
                os.fsync(target)
                same_name(target, _PENDING, fd)
                _verify(fd, uid, links + 1, payload)
                record(b'pending\n')
                _identity(directory, target, uid)
                _entries(target, expected | {_PENDING})
                same_name(target, _PENDING, fd)
                _verify(fd, uid, links + 1, payload)
                _header(attempt)
                _remaining(deadline)
                yield
            finally:
                # Exclusive access is required across the final stat and unlink.
                _verify(fd, uid, links + 1, payload)
                same_name(target, _PENDING, fd)
                os.unlink(_PENDING, dir_fd=target)
                check_file(fd, uid, 43, links)
        _identity(directory, target, uid)
        require(empty(target), 'directory changed')
        record(b'removed\n')
