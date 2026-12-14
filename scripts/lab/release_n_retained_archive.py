"""One reviewed L08D archive operation. No CLI, cleanup or account operations.

The trusted coordinator supplies a verified root descriptor, a separately
provisioned private durable journal directory at DATA/JOURNAL, the reviewed
manifest bytes and independent canonical pin. It must keep exclusive host
access throughout, including all ancestors, and separately recheck boot,
quiescence, mount boundaries, receipt and preservation inventory. The journal
lock excludes competing invocations of this module only.

verify_source(parent_fd, basename, original_path, expected_row) must return
True after checking the complete metadata inventory against the pinned row.
The same check runs after movement. Exclude only the moved root's change time.
Never follow symlinks or read secrets. On failure retain everything. An
incomplete metadata record or unmarked anchor requires independent review.
"""
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import os
import stat
import sys

import release_n_retained_manifest as manifest


ANCHOR = '.shapebox-l08d-369368dfb1a4'
JOURNAL = ANCHOR + '.journal'
ROOTS = ('/etc', '/opt', '/var/lib', manifest.DATA)
SOURCES = tuple(manifest.UNITS) + tuple(manifest.DIRECTORIES)  # service-install last
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def require(ok):
    if not ok:
        raise ValueError('retained archive refused')


def rename_exclusive(parent, name, target, dest):
    # No check-then-rename fallback, even when both names look safe.
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'linux':
        rename, flag = libc.renameat2, 1  # RENAME_NOREPLACE
    elif sys.platform == 'darwin':
        rename, flag = libc.renameatx_np, 4  # RENAME_EXCL, local tests
    else:
        raise ValueError('exclusive rename unavailable')
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(name), target, os.fsencode(dest), flag) != 0:
        raise OSError(ctypes.get_errno(), 'exclusive archive rename refused')


def owner(st, uid=0):
    return st.st_uid == st.st_gid == uid


def identity(st):
    return [st.st_dev, st.st_ino]


def info(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def directory(stack, parent, name, *, private=False):
    fd = os.open(name, DIR, dir_fd=parent)
    stack.callback(os.close, fd)
    st = os.fstat(fd)
    require(owner(st) and not st.st_mode & 0o022 and (not private or stat.S_IMODE(st.st_mode) == 0o700))
    return fd


def names(fd, limit):
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            require(len(result) < limit)
            result.add(entry.name)
    return result


def read_checked(parent, name, before, bound, mode, *, expected=None):
    require(before is not None and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and owner(before) and stat.S_IMODE(before.st_mode) == mode and 0 < before.st_size <= bound)
    with os.fdopen(os.open(name, READ, dir_fd=parent), 'rb') as stream:
        require(os.path.samestat(before, os.fstat(stream.fileno())))
        data = stream.read(before.st_size + 1)
        if expected is not None:
            require(data == expected)
            # A complete record may be readable after an interrupted write
            # even though its previous fsync failed or never ran.
            os.fsync(stream.fileno())
            os.fsync(parent)
        after = os.fstat(stream.fileno())
        require(len(data) == before.st_size and after.st_ctime_ns == before.st_ctime_ns
                and os.path.samestat(after, os.stat(name, dir_fd=parent, follow_symlinks=False)))
        return data


def record(parent, name, value, *, create):
    data = manifest.canonical(value) + b'\n'
    if create:
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=parent)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                require(n > 0)
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
    read_checked(parent, name, info(parent, name), 4096, 0o600, expected=data)


def check_object(parent, path, row, verify_source):
    name = os.path.basename(path)
    st = info(parent, name)
    require(st is not None and identity(st) == [row['device'], row['inode']]
            and owner(st, row['uid']) and stat.S_IMODE(st.st_mode) == row['mode'])
    if path in manifest.UNITS:
        data = read_checked(parent, name, st, 1 << 20, 0o644)
        require(hashlib.sha256(data).hexdigest() == row['sha256'])
    else:
        require(stat.S_ISDIR(st.st_mode))
    require(verify_source(parent, name, path, row.copy()) is True)
    after = info(parent, name)
    require(after is not None and os.path.samestat(st, after) and st.st_ctime_ns == after.st_ctime_ns)


def destination(path):
    return '/etc' if path in manifest.UNITS else os.path.dirname(path)


def archive(root_fd, journal_fd, manifest_raw, baseline_sha256, *, verify_source):
    manifest.validate(manifest_raw, baseline_sha256)
    reviewed = manifest.review(manifest_raw)
    rows = reviewed['installation']
    protected = {(a['device'], a['inode']) for a in reviewed['preserve_anchors'].values()}
    require(callable(verify_source) and os.geteuid() == 0)
    with ExitStack() as stack:
        dirs = {'/': directory(stack, root_fd, '.')}
        for path in ('/etc', '/etc/systemd', '/etc/systemd/system', '/opt', '/var', '/var/lib', manifest.DATA):
            parent, name = os.path.split(path)
            dirs[path] = directory(stack, dirs[parent], name, private=path == manifest.DATA)
        journal = directory(stack, dirs[manifest.DATA], JOURNAL, private=True)
        require(os.path.samestat(os.fstat(journal), os.fstat(journal_fd)))
        parents = {tuple(identity(os.fstat(fd))) for fd in (*dirs.values(), journal)}
        require(len(parents) == len(dirs) + 1 and not protected.intersection(parents))
        fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
        anchors = {}
        context = dict(version=1, run=manifest.RUN, baseline=baseline_sha256,
                       journal=identity(os.fstat(journal)),
                       parents={p: identity(os.fstat(fd)) for p, fd in dirs.items()})

        def bound():
            for path, fd in dirs.items():
                if path != '/':
                    parent, name = os.path.split(path)
                    st = info(dirs[parent], name)
                    require(st is not None and os.path.samestat(st, os.fstat(fd))
                            and owner(st) and not st.st_mode & 0o022
                            and (path != manifest.DATA or stat.S_IMODE(st.st_mode) == 0o700))
            for parent, name, fd in [(dirs[manifest.DATA], JOURNAL, journal),
                                     *((dirs[p], ANCHOR, a) for p, a in anchors.items())]:
                st = info(parent, name)
                require(st is not None and os.path.samestat(st, os.fstat(fd))
                        and owner(st) and stat.S_IMODE(st.st_mode) == 0o700)

        # Only a contiguous prefix is replayable. Every successful creation
        # and move has its own intent before it and durable receipt after it.
        steps = ROOTS + SOURCES
        sequence = [f'{i:02d}.{phase}' for i in range(len(steps)) for phase in ('intent', 'done')]
        recorded = names(journal, len(sequence))
        require(recorded == set(sequence[:len(recorded)]))
        count = len(recorded)

        def step(i, done, extra):
            index = 2*i + int(done)
            value = dict(context, path=steps[i], phase='done' if done else 'intent', **extra)
            record(journal, sequence[index], value, create=index >= count)

        # Refuse every existing unowned destination, even if it is empty.
        for i, root in enumerate(ROOTS):
            st = info(dirs[root], ANCHOR)
            if st is None:
                require(count <= 2*i+1)
                continue
            require(count >= 2*i+1)
            fd = directory(stack, dirs[root], ANCHOR, private=True)
            require(tuple(identity(os.fstat(fd))) not in protected)
            anchors[root] = fd
            record(fd, '.owner.json', dict(context, root=root, anchor=identity(st)), create=False)

        def inventory(completed):
            expected = {p: {'.owner.json'} for p in anchors}
            for i, path in enumerate(SOURCES, len(ROOTS)):
                parent, name = os.path.split(path)
                src, root = dirs[parent], destination(path)
                target = anchors.get(root)
                here = info(src, name) is not None
                there = target is not None and info(target, name) is not None
                require(here != there)
                require((completed <= 2*i+1 if here else completed >= 2*i+1)
                        and rows[path]['device'] == os.fstat(dirs[root]).st_dev)
                if there:
                    expected[root].add(name)
                check_object(src if here else target, path, rows[path], verify_source)
            for root, fd in anchors.items():
                require(names(fd, len(expected[root])) == expected[root])
            bound()

        inventory(count)
        for i, root in enumerate(ROOTS):
            bound()
            step(i, False, {})
            if root not in anchors:
                os.mkdir(ANCHOR, 0o700, dir_fd=dirs[root])
                fd = directory(stack, dirs[root], ANCHOR, private=True)
                anchors[root] = fd
                record(fd, '.owner.json', dict(context, root=root, anchor=identity(os.fstat(fd))), create=True)
            os.fsync(dirs[root])
            bound()
            step(i, True, dict(anchor=identity(os.fstat(anchors[root]))))

        for i, path in enumerate(SOURCES, len(ROOTS)):
            parent, name = os.path.split(path)
            src, dst = dirs[parent], anchors[destination(path)]
            row = rows[path]
            evidence = dict(source=[row['device'], row['inode']], anchor=identity(os.fstat(dst)))
            bound()
            step(i, False, evidence)
            if info(src, name) is not None:
                require(count <= 2*i+1 and info(dst, name) is None)
                check_object(src, path, row, verify_source)
                bound()
                rename_exclusive(src, name, dst, name)
            else:
                require(count >= 2*i+1)
            os.fsync(dst)
            os.fsync(src)
            require(info(src, name) is None)
            check_object(dst, path, row, verify_source)
            bound()
            step(i, True, evidence)
        inventory(len(sequence))
        require(names(journal, len(sequence)) == set(sequence))
        return dict(run_id=manifest.RUN, baseline_sha256=baseline_sha256, verified_moves=len(SOURCES))
