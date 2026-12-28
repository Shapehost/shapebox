"""Construct a private LW13 manifest under a caller-pinned Linux directory.

The caller supplies reviewed identity, holds exclusion and protects the
returned bytes. No live targeting, publication or power operations here.
"""
from contextlib import contextmanager
import hashlib
import json
import os
import stat
import sys

import reboot_inventory_compare as journal


MAX_FILES = journal.MAX_FILES
MAX_ENTRIES = 2 * MAX_FILES
MAX_BYTES = 1 << 40
LIMIT = journal.LIMIT


def _check(condition):
    if not condition:
        raise ValueError


def _mount(fd):
    with open('/proc/self/fdinfo/%d' % fd, 'rb') as info:
        for line in info:
            if line.startswith(b'mnt_id:'):
                return int(line.split()[1])
    raise ValueError


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _component(name):
    _check(type(name) is str and name not in ('', '.', '..') and name.isprintable()
           and '/' not in name and '\\' not in name and len(name.encode()) <= 255)


@contextmanager
def _entry(parent, name, mount, directory):
    # Inspect before opening for I/O. A raced device or FIFO must never
    # become a read target. Reopen only the pinned inode through procfs.
    pin = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        st = os.fstat(pin)
        stamp = _stamp(st)
        _check(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
        _check(_mount(pin) == mount)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOATIME | os.O_NOCTTY
        if directory:
            flags |= os.O_DIRECTORY
        fd = os.open('/proc/self/fd/%d' % pin, flags)
        try:
            _check(_stamp(os.fstat(fd)) == stamp and _mount(fd) == mount)
            yield fd, st
            _check(_stamp(os.fstat(fd)) == stamp)
            current = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            try:
                _check(_stamp(os.fstat(current)) == stamp and _mount(current) == mount)
            finally:
                os.close(current)
        finally:
            os.close(fd)
    finally:
        os.close(pin)


def _hash(fd, size):
    result = hashlib.sha256()
    remaining = size
    while remaining:
        block = os.read(fd, min(remaining, 1 << 20))
        _check(block)
        result.update(block)
        remaining -= len(block)
    _check(not os.read(fd, 1))
    return result.hexdigest()


def _walk(parent, name, mount, rows, expected=None):
    seen = {}
    total = encoded = path_bytes = 0

    def visit(base, leaf, path, directory, depth):
        nonlocal total, encoded, path_bytes
        path_bytes += len(path.encode())
        _check(path_bytes <= LIMIT)
        _check(depth <= 128 and len(path.encode()) < 4096 and len(seen) <= MAX_ENTRIES)
        with _entry(base, leaf, mount, directory) as (fd, st):
            stamp = _stamp(st)
            _check(path not in seen and (expected is None or expected.get(path) == stamp))
            seen[path] = stamp
            if directory:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        _component(entry.name)
                        child = path + '/' + entry.name if path else entry.name
                        visit(fd, entry.name, child, entry.is_dir(follow_symlinks=False), depth + 1)
            elif expected is None:
                total += st.st_size
                _check(0 <= st.st_size and total <= MAX_BYTES and len(rows) < MAX_FILES)
                row = dict(path=path, size=st.st_size, mode=stat.S_IMODE(st.st_mode),
                           nlink=st.st_nlink, sha256=_hash(fd, st.st_size))
                encoded += len(json.dumps(row, separators=(',', ':')))
                _check(encoded <= LIMIT)
                rows.append(row)

    visit(parent, name, '', True, 0)
    _check(expected is None or expected == seen)
    return seen


def _encode(doc):
    raw = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
    _check(len(raw) <= LIMIT)
    journal.inventory(raw, hashlib.sha256(raw).hexdigest(), doc['phase'])
    return raw


def capture(parent_fd, name, identity, *, before=None, before_sha256=None):
    """Return one complete manifest or refuse without disclosing paths."""
    try:
        _check(sys.platform == 'linux' and type(parent_fd) is int and parent_fd >= 0)
        _component(name)
        _check(type(identity) is dict and identity.keys() == {*journal.IDENTITY, 'boot_id'})
        doc = dict(identity, schema=journal.SCHEMA, phase='before', files=[])
        if before is not None:
            prior, files = journal.inventory(before, before_sha256, 'before')
            _check(files and prior['boot_id'] != doc['boot_id'])
            _check(all(prior[k] == doc[k] for k in journal.IDENTITY))
            doc.update(phase='after', before_sha256=before_sha256)
        else:
            _check(before_sha256 is None)
        _encode(doc)
        root = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent_fd)
        try:
            mount, stamp = _mount(root), _stamp(os.fstat(root))
            seen = _walk(parent_fd, name, mount, doc['files'])
            _check(seen[''] == stamp and (before is not None or doc['files']))
            doc['files'].sort(key=lambda row: row['path'])
            raw = _encode(doc)
            if before is not None:
                journal.compare(before, raw, before_sha256, hashlib.sha256(raw).hexdigest())
            _walk(parent_fd, name, mount, doc['files'], seen)
            _check(_stamp(os.fstat(root)) == stamp)
            return raw
        finally:
            os.close(root)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, KeyError):
        raise ValueError('incomplete or inconsistent journal capture') from None
