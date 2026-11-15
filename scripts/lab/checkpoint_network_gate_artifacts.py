"""Preserve the actual released marker before disposable lab work is removed."""
import hashlib
import json
import os
from pathlib import Path
import stat


def archive_released_marker(work, report):
    source = Path(work) / 'checkpoint-gate-observer' / 'released.json'
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and 0 < st.st_size <= 1 << 20):
            raise ValueError('Unsafe released gate marker')
        raw = os.read(fd, (1 << 20) + 1)
        if len(raw) != st.st_size:
            raise ValueError('Released gate marker changed or exceeds bound')
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get('version') != 1:
            raise ValueError('Invalid released gate marker')
    finally:
        os.close(fd)
    target = Path(report) / 'checkpoint-gate-released.json'
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw); output.flush(); os.fsync(output.fileno())
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(directory)
    finally: os.close(directory)
    return dict(file=target.name, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
