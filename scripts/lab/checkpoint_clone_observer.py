"""Offline Linux scratch observation of a stopped fixture's retained data image.

The caller supplies reviewed descriptors, identity and a separately retained
acknowledgment. No path discovery, mounting, repair or lifecycle operation.
"""
from contextlib import contextmanager
import fcntl
import os
import re
import selectors
import stat
import subprocess
import sys
import time

from checkpoint_clone_prefix import verify_prefix
from checkpoint_io_reliability_fixture import MAX_RECORDS, RECORD_BYTES, WRITER_SCRIPT

# The log lives directly under the guest's data mount.
_DATA = re.search(r'^data_log=\$\{AC_IO_DATA_LOG:-/data/([a-z0-9.-]+)\}$', WRITER_SCRIPT, re.M)
if not _DATA or _DATA[1] in ('.', '..'):
    raise ValueError('unknown writer data log')
LOG = '/' + _DATA[1]
ENV = {'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}


def _reflink(source_fd, target_fd):
    # Linux FICLONE. Never substitute a non-atomic byte copy.
    fcntl.ioctl(target_fd, 0x40049409, source_fd)


class _Output:
    """Bound both debugfs streams and the elapsed time, including suffix reads."""
    def __init__(self, process, selector, deadline, limit):
        self.selector, self.deadline, self.remaining = selector, deadline, limit
        self.errors = bytearray()
        for stream in (process.stdout, process.stderr):
            selector.register(stream, selectors.EVENT_READ, stream is process.stderr)

    def read(self, size):
        while self.selector.get_map():
            wait = self.deadline - time.monotonic()
            if wait <= 0:
                raise ValueError('filesystem reader timed out')
            for key, _ in self.selector.select(wait):
                chunk = os.read(key.fd, 1024 if key.data else min(size, self.remaining + 1))
                if not chunk:
                    self.selector.unregister(key.fd)
                elif key.data:
                    self.errors.extend(chunk)
                    if len(self.errors) > 1024:
                        raise ValueError('unexpected filesystem diagnostics')
                else:
                    self.remaining -= len(chunk)
                    if self.remaining < 0:
                        raise ValueError('unexpected writer log length')
                    return chunk
        return b''


@contextmanager
def _reader(fd, tool, args, limit):
    cmd = ['/usr/sbin/' + tool, *args, '/proc/self/fd/' + str(fd)]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, env=ENV, pass_fds=(fd,), cwd='/',
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 120
            with selectors.DefaultSelector() as selector:
                output = _Output(proc, selector, deadline, limit)
                yield output
                while output.read(65536):
                    pass
                if proc.wait(timeout=max(0, deadline - time.monotonic())) or not re.fullmatch(
                        tool.encode() + rb' [0-9.]+ \([^\r\n]+\)\n', output.errors):
                    raise ValueError('unexpected filesystem reader result')
        except subprocess.TimeoutExpired as exc:
            raise ValueError('scratch inspection timed out') from exc
        finally:
            if proc.poll() is None:
                proc.kill()


def _inspect(fd, ack, expected_sha256):
    # e2fsck -fn can report a wrong free-block count and still exit zero.
    # Require all five passes and only the unlabeled image summary.
    with _reader(fd, 'e2fsck', ['-fn'], 2048) as output:
        report = b''.join(iter(lambda: output.read(2048), b''))
    passes = (b'Pass 1: Checking inodes, blocks, and sizes\n'
              b'Pass 2: Checking directory structure\n'
              b'Pass 3: Checking directory connectivity\n'
              b'Pass 4: Checking reference counts\n'
              b'Pass 5: Checking group summary information\n')
    summary = (b'/proc/self/fd/' + str(fd).encode() +
               rb': [0-9]+/[0-9]+ files \([0-9]+\.[0-9]% non-contiguous\), [0-9]+/[0-9]+ blocks\n')
    if not re.fullmatch(re.escape(passes) + summary, report):
        raise ValueError('scratch filesystem check failed')
    with _reader(fd, 'debugfs', ['-R', 'cat ' + LOG], MAX_RECORDS * RECORD_BYTES) as output:
        return verify_prefix(output, ack, expected_sha256)


def observe(source_fd, scratch_fd, *, device, inode, size, ack, expected_sha256):
    """Check a single regular data image in an already isolated offline fixture."""
    if sys.platform != 'linux' or os.uname().machine not in ('x86_64', 'aarch64'):
        raise ValueError('unsupported clone platform')
    if (any(type(n) is not int or n <= 0 for n in (device, inode, size, ack))
            or size > 1 << 30 or ack >= MAX_RECORDS or ack * RECORD_BYTES > size
            or type(expected_sha256) is not str or not re.fullmatch('[a-f0-9]{64}', expected_sha256)):
        raise ValueError('invalid image or acknowledgment')
    src, directory = os.fstat(source_fd), os.fstat(scratch_fd)
    flags = fcntl.fcntl(source_fd, fcntl.F_GETFL)
    if (not stat.S_ISREG(src.st_mode) or src.st_nlink != 1
            or flags & (os.O_ACCMODE | os.O_PATH) != os.O_RDONLY
            or (src.st_dev, src.st_ino, src.st_size) != (device, inode, size)):
        raise ValueError('unexpected source image')
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_dev != device
            or directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) != 0o700):
        raise ValueError('private scratch directory required')
    target = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_EXCL, 0o600, dir_fd=scratch_fd)
    try:
        _reflink(source_fd, target)
        clone = os.fstat(target)
        if clone.st_size != size or clone.st_nlink or clone.st_ino == inode:
            raise ValueError('incomplete scratch clone')
        with open('/proc/self/fd/' + str(target), 'rb') as reader:
            result = _inspect(reader.fileno(), ack, expected_sha256)
        end = os.fstat(source_fd)
        if any(getattr(end, key) != getattr(src, key)
               for key in ('st_size', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')):
            raise ValueError('source image changed during inspection')
        return result
    finally:
        os.close(target)
