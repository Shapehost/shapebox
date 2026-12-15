#!/usr/bin/env python3
"""Read only v3 path and unit absence on an authorized, quiescent Linux host."""
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_n_reinstall_preflight import DEFAULT_DATA, DEFAULT_PATHS, UNITS, require  # noqa: E402

SYSTEMCTL = '/usr/bin/systemctl'
FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC


def protected(st):
    require(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022)


def observe_path(path):
    """Walk from root with no symlink traversal. Only a missing leaf is absent."""
    parent = os.open('/', FLAGS)
    try:
        parts = Path(path).parts
        for component in parts[:-1]:
            if component != '/':
                child = os.open(component, FLAGS, dir_fd=parent)
                os.close(parent)
                parent = child
            directory = os.fstat(parent)
            protected(directory)
            require(stat.S_ISDIR(directory.st_mode))
        if str(Path(path).parent) == DEFAULT_DATA:
            require(stat.S_IMODE(directory.st_mode) == 0o700)
        try:
            leaf = os.lstat(parts[-1], dir_fd=parent)
        except FileNotFoundError as e:
            require(path != SYSTEMCTL and e.errno == errno.ENOENT)
            return directory.st_dev, directory.st_ino
        require(path == SYSTEMCTL and stat.S_ISREG(leaf.st_mode) and leaf.st_mode & stat.S_IXUSR)
        protected(leaf)
        return directory.st_dev, directory.st_ino, leaf.st_dev, leaf.st_ino
    finally:
        os.close(parent)


def observe_unit(name):
    expected = dict(Id=name, LoadState='not-found', ActiveState='inactive', SubState='dead',
                    MainPID='0', FragmentPath='', DropInPaths='', UnitFileState='')
    result = subprocess.run(
        [SYSTEMCTL, '--system', '--no-pager', 'show', '--all', '--property=' + ','.join(expected), name],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        env={'LANG': 'C', 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    # Some systemd releases return LSB 4 (unknown service) for a missing unit.
    # Neither exit code alone proves absence. Require every property exactly once.
    require(result.returncode in (0, 4) and result.stderr == b'' and len(result.stdout) <= 4096)
    lines = result.stdout.decode('ascii').split('\n')
    require(lines[-1] == '' and sorted(lines[:-1]) == sorted(k + '=' + v for k, v in expected.items()))
    return dict(load_state='not-found', active_state='inactive', main_pid=0,
                fragment_path='', drop_ins=[], unit_file_state='')


def collect():
    require(sys.platform == 'linux' and os.geteuid() == 0)
    paths = sorted(DEFAULT_PATHS | {SYSTEMCTL})
    before = {path: observe_path(path) for path in paths}
    units = {name: observe_unit(name) for name in sorted(UNITS)}
    require({path: observe_path(path) for path in paths} == before)
    return dict(paths=dict.fromkeys(DEFAULT_PATHS, 'absent'), units=units)


def main(argv):
    try:
        require(not argv)
        result = collect()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print('v3 path and unit observation refused', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
