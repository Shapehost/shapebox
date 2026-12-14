"""Offline R8 step 13 review of private sweep copies. No drill verdict."""
import contextlib
import json
import os
from pathlib import Path
import re
import stat
import sys


LAYOUTS = {
    'standard': ('baseline', 'running', 'rebooted', 'torn-down'),
    'failed-install': ('baseline', 'failed-install', 'torn-down'),
    'stopped-before-workload': ('baseline', 'torn-down'),
}
# Fixed labels only, including for the per-user runtime mount. Preserve order.
REQUIRED = {b'/': 'root', b'/run': 'run', b'/sys/fs/cgroup': 'cgroup',
            b'/var/lib/shapebox': 'data'}
MOUNTS = {
    **REQUIRED, b'/dev': 'devices', b'/dev/shm': 'shared_memory',
    b'/run/lock': 'locks', b'/boot': 'boot', b'/boot/efi': 'efi',
    b'/run/user/0': 'root_runtime', b'/run/netns': 'namespaces',
    b'/run/credentials/shapebox-node.service': 'node_credentials',
}
EMPTY = ('names', 'units', 'kernel-objects', 'environment', 'journal',
         'netns-objects', 'find-errors')
FILES = {name + '.txt' for name in EMPTY} | {'mounts.txt', 'journal-unfiltered-count.txt'}
DIRECTORY = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


def require(condition):
    if not condition:
        raise ValueError('invalid sweep evidence')


@contextlib.contextmanager
def directory(parent, name, expected):
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
        missing = set(expected)
        with os.scandir(fd) as entries:
            for entry in entries:
                require(entry.name in missing)
                missing.remove(entry.name)
        require(not missing)
        yield fd
        require(os.fstat(fd).st_ctime_ns == info.st_ctime_ns)
    finally:
        os.close(fd)


def read(fd, name, limit):
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
            and info.st_size <= limit)
    # Never open a nonempty findings file or read its contents for diagnostics.
    source = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    try:
        opened = os.fstat(source)
        require(os.path.samestat(info, opened) and info.st_ctime_ns == opened.st_ctime_ns)
        raw = os.read(source, limit + 1) if limit else b''
        require(len(raw) == info.st_size and os.fstat(source).st_ctime_ns == info.st_ctime_ns)
        return raw
    finally:
        os.close(source)


def sweep(fd):
    for name in EMPTY:
        read(fd, name + '.txt', 0)
    count = read(fd, 'journal-unfiltered-count.txt', 11)
    require(re.fullmatch(rb'(0|[1-9][0-9]{0,9})\n', count))
    raw = read(fd, 'mounts.txt', 4096)
    require(raw.endswith(b'\n'))
    paths = raw[:-1].split(b'\n')
    require(len(paths) == len(set(paths)) and REQUIRED.keys() <= set(paths) <= MOUNTS.keys())
    return {'mounts': [MOUNTS[p] for p in paths], 'required_mounts': len(REQUIRED),
            'line_counts': dict.fromkeys(EMPTY, 0), 'journal_unfiltered_count': int(count),
            'journal_classification_needed': int(count) != 0}


@contextlib.contextmanager
def private_copy(path, expected):
    require(path.is_absolute() and '..' not in path.parts)
    # Walk from / without following intermediate links. The input is a
    # quiescent, private copy made by the reviewer, never the active VM.
    parent = os.open('/', DIRECTORY)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        with directory(parent, path.name, expected) as root:
            yield root
    finally:
        os.close(parent)


def review(layout, path):
    require(layout in LAYOUTS)
    phases = LAYOUTS[layout]
    with private_copy(path, ['sweep-' + p for p in phases]) as root:
        results = {}
        for phase in phases:
            with directory(root, 'sweep-' + phase, FILES) as fd:
                results[phase] = sweep(fd)
    for phase in ('baseline', 'torn-down'):
        require('node_credentials' not in results[phase]['mounts'])
    return {'scope': 'offline_sweep_files_only', 'layout': layout, 'sweeps': results}


def transcripts(counts, path):
    # Independent counts from the operator log. Zero requires a reason.
    require(re.fullmatch(r'(?:0|[1-9][0-9]{0,2})(?:,(?:0|[1-9][0-9]{0,2})){11}', counts))
    expected = list(map(int, counts.split(',')))
    require(any(expected))
    names = [f'step-{step:02d}.jsonl' for step in range(1, 13)]
    results = []
    with private_copy(path, names) as root:
        for name, count in zip(names, expected):
            raw = read(root, name, 8 << 20)
            require(raw.endswith(b'\n'))
            lines = raw[:-1].split(b'\n')
            require(len(lines) == max(count, 1))
            failures = 0
            for line in lines:
                # Arrays avoid ambiguous duplicate JSON keys.
                row = json.loads(line.decode('utf-8'))
                require(type(row) is list and len(row) == (3 if count else 1))
                require(type(row[0]) is str and row[0].strip())
                if count:
                    require(type(row[1]) is int and 0 <= row[1] <= 255)
                    require(type(row[2]) is str)
                    failures += int(row[1] != 0)
            results.append({'commands': count, 'nonzero': failures, 'skipped': count == 0})
    return {'scope': 'offline_transcript_structure_only', 'steps': results}


def main(args):
    try:
        if args[:1] == ['transcripts']:
            require(len(args) == 3)
            result = transcripts(args[1], Path(args[2]))
        else:
            require(len(args) == 2)
            result = review(args[0], Path(args[1]))
    except (ValueError, OSError, RecursionError):
        print('R8 sweep review refused', file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
