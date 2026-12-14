"""Plan-only by default. Fixed parent-local Linux pressure measurements.

Independent operator approval, a trusted installation, private evidence
storage and exclusive lab scheduling are prerequisites for any execution.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from m5_parent_capacity import coordinator, observe, recheck

require = recheck.require
KIND = 's39-parent-pressure-v1'
UNITS = ('memory', 'io')
UUID = r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'
FIELDS = {'scope', 'directory', 'sources', 'machine_id', 'boot_id', 'ci_uuid',
          'not_before', 'expires_at', 'memory_floor_bytes', 'max_gap_seconds', 'cleanup_seconds'}
PSI = re.compile(r'(some|full) avg10=(\d{1,3}\.\d{2}) avg60=(\d{1,3}\.\d{2}) '
                 r'avg300=(\d{1,3}\.\d{2}) total=(\d{1,20})')


def sources():
    paths = (Path(__file__), Path(coordinator.__file__), Path(recheck.__file__), Path(observe.__file__))
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def read(path, limit=1024, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), 'file_type')
        if private:
            require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600 and
                    st.st_nlink == 1 and 0 < st.st_size <= limit, 'private_approval')
        raw = stream.read(limit + 1)
        require(0 < len(raw) <= limit and raw.endswith(b'\n'), 'short_or_long_read')
        if private:
            require(len(raw) == st.st_size and os.fstat(fd).st_ctime_ns == st.st_ctime_ns, 'approval_changed')
        return raw


def pressure(resource):
    require(resource in UNITS, 'resource')
    lines = read('/proc/pressure/' + resource).decode('ascii').splitlines()
    require(len(lines) == 2, 'pressure_rows')
    result = {}
    for kind, line in zip(('some', 'full'), lines):
        match = PSI.fullmatch(line)
        require(match and match[1] == kind, 'pressure_format')
        averages = [int(x.replace('.', '')) for x in match.groups()[1:4]]
        total = int(match[5])
        require(max(averages) <= 10000 and total < 1 << 64, 'pressure_range')
        result[kind] = dict(avg10_bp=averages[0], avg60_bp=averages[1],
                            avg300_bp=averages[2], total_us=total)
    return result


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate_field')
    return result


def execute(directory, pin):
    require(re.fullmatch('[0-9a-f]{64}', pin) and directory.is_absolute()
            and directory.resolve(strict=True) == directory, 'request')
    approval = directory / 'approval.json'

    def approved():
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o700, 'private_directory')
        raw = read(approval, 4096, private=True)
        require(hashlib.sha256(raw).hexdigest() == pin, 'approval_pin')
        return raw

    plan = json.loads(approved().decode('ascii'), object_pairs_hook=unique)
    require(type(plan) is dict and set(plan) == FIELDS and plan['scope'] == KIND
            and plan['directory'] == str(directory) and plan['sources'] == sources(), 'plan')
    require(re.fullmatch('[0-9a-f]{32}', plan['machine_id']) and re.fullmatch(UUID, plan['boot_id'])
            and re.fullmatch(UUID, plan['ci_uuid']), 'identity')
    start, end = plan['not_before'], plan['expires_at']
    require(type(start) is int and type(end) is int and start <= time.time() < end <= start + 48*3600,
            'window')
    window = recheck.CapacityWindow(plan['ci_uuid'], plan['memory_floor_bytes'], end, plan['max_gap_seconds'])
    readings = {}

    def authorize(_unit):
        approved()
        require(plan['sources'] == sources(), 'source_changed')
        require(start <= time.time() < end and recheck.elapsed() < window.deadline, 'window')
        require(read('/etc/machine-id') == (plan['machine_id'] + '\n').encode('ascii') and
                read('/proc/sys/kernel/random/boot_id') == (plan['boot_id'] + '\n').encode('ascii'),
                'host_changed')
        return True

    def capture(resource):
        def measure(_sample):
            authorize(None)
            readings[resource] = pressure(resource)
            return True
        return coordinator.Unit(resource, 2, measure)

    # The directory lock serializes this request only. An independent lab
    # coordinator must already hold the exclusive host allocation.
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        authorize(None)
        coordinator.run_queue(window, [capture(key) for key in UNITS], authorize=authorize,
                              cleanup_seconds=plan['cleanup_seconds'], journal=directory / 'queue.jsonl')
        authorize(None)
    finally:
        os.close(fd)
    return dict(scope=KIND, approval_sha256=pin, pressure=readings)


def main(args):
    if not args:
        print(json.dumps(dict(mode='plan', scope=KIND, units=UNITS, sources=sources()), sort_keys=True))
        return 0
    original = observe.ENV
    try:
        require(len(args) == 3 and args[0] == '--approved-measurement' and sys.platform == 'linux'
                and sys.flags.isolated and sys.dont_write_bytecode, 'execution_mode')
        observe.ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C')
        result = execute(Path(args[1]), args[2])
    except (OSError, ValueError, TypeError, RecursionError, recheck.StopWork):
        print('parent measurement refused or incomplete', file=sys.stderr)
        return 1
    finally:
        observe.ENV = original
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
