"""Read the supervised operation's terminal record from reviewed node state."""
from contextlib import contextmanager, ExitStack
import json
import os
import re
import stat

from publication_decoder_evidence import require, unique


def _open(stack, name, parent=None, *, directory=True):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    fd = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _directories(stack, path, uid):
    parent = _open(stack, '/')
    for part in path.split('/')[1:]:
        require(part not in ('', '.', '..'), 'noncanonical state path')
        parent = _open(stack, part, parent)
    state = os.fstat(parent)
    require(state.st_uid == uid and not state.st_mode & 0o022, 'unexpected state directory')
    directory = _open(stack, 'publication-restores', parent)
    journal = os.fstat(directory)
    require(journal.st_uid == uid and stat.S_IMODE(journal.st_mode) == 0o700,
            'unexpected journal directory')
    return directory, (state.st_dev, state.st_ino, journal.st_dev, journal.st_ino)


def _stamp(st, uid):
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_uid == uid and st.st_nlink == 1 and 0 < st.st_size <= 65536,
            'unexpected journal record')
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@contextmanager
def journal_reader(state_dir, service_uid, operation_id):
    """Pin both existing directories before ready. Read once after worker EOF."""
    require(isinstance(state_dir, str) and state_dir.startswith('/')
            and type(service_uid) is int and service_uid >= 0
            and re.fullmatch('[0-9a-f]{32}', operation_id), 'invalid journal inputs')
    name = operation_id + '.json'
    with ExitStack() as stack:
        directory, identity = _directories(stack, state_dir, service_uid)
        available = True

        def read_journal():
            nonlocal available
            require(available, 'journal reader closed')
            available = False
            with ExitStack() as files:
                fd = _open(files, name, directory, directory=False)
                expected = _stamp(os.fstat(fd), service_uid)
                with os.fdopen(fd, 'rb', closefd=False) as record:
                    raw = record.read(65537)
                require(len(raw) == expected[2], 'journal size changed')
                result = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
                current, observed = _directories(files, state_dir, service_uid)
                require(observed == identity, 'journal directory changed')
                entry = os.stat(name, dir_fd=current, follow_symlinks=False)
                require(_stamp(entry, service_uid) == expected == _stamp(os.fstat(fd), service_uid),
                        'journal record changed')
                return result

        try:
            yield read_journal
        finally:
            available = False
