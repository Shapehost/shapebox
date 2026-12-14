"""Read-only, parent-local LAB-07 checks for a serialized lab02 work queue.

The coordinator supplies a reviewed CI guest UUID, memory floor, expiry
and sampling interval. Never turn a negative M5 observation into a pass.
No SSH, lifecycle actions, exception flags or automatic restarts.
"""
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import NamedTuple

from . import observe


class StopWork(RuntimeError):
    """Stop admitting new work. Reconcile any active job independently."""


def require(condition, reason):
    if not condition:
        raise StopWork(reason)


class Sample(NamedTuple):
    inventory: tuple
    available: int
    projected: int
    memory: int


def inventory(ci_uuid):
    expected = [uuid for _, _, uuid in observe.DOMAINS] + [ci_uuid]
    require(isinstance(ci_uuid, str) and re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', ci_uuid)
            and len(set(expected)) == 3, 'ci_identity')
    domains = observe.virsh('list', '--all', '--uuid')
    require(domains and sorted(domains.split()) == sorted(expected), 'guest_set')
    states = []
    for uuid in expected:
        raw = observe.virsh('dominfo', uuid)
        require(raw, 'guest_unreadable')
        fields = {}
        for key in ('UUID', 'State', 'Autostart', 'Id'):
            values = re.findall(r'^' + key + r':[ \t]*(\S(?:.*\S)?)$', raw, re.MULTILINE)
            require(len(values) == 1, 'guest_fields')
            fields[key] = values[0]
        require(fields['UUID'] == uuid and fields['Autostart'] in ('enable', 'disable'), 'guest_identity')
        if uuid == expected[0]:
            require(fields['State'] == 'shut off' and fields['Id'] == '-' and
                    fields['Autostart'] == 'disable', 'lab01_state')
        else:
            require(fields['State'] == 'running' and re.fullmatch('[1-9][0-9]*', fields['Id']), 'active_state')
        states.append((uuid, fields['Id'], fields['Autostart']))

    # Only the reviewed single fully allocated raw CI disk is supported.
    xml = observe.parse_xml(observe.virsh('dumpxml', ci_uuid), 'domain', 'ci')
    require(xml is not None and xml.findtext('uuid') == ci_uuid, 'ci_identity')
    disks = xml.findall('./devices/disk')
    require(len(disks) == 1 and disks[0].get('type') == 'file' and disks[0].get('device') == 'disk'
            and disks[0].find('readonly') is None and disks[0].find('transient') is None
            and disks[0].find('driver') is not None and disks[0].find('driver').get('type') == 'raw'
            and disks[0].find('source') is not None, 'ci_disk')
    name = disks[0].find('source').get('file')
    require(observe.clean(name, observe.PATH_RE) != 'invalid', 'ci_path')
    st = os.lstat(name)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0 and st.st_blocks * 512 >= st.st_size,
            'ci_allocation')
    require((observe.virsh('domblkerror', ci_uuid) or '').strip() == 'No errors found', 'ci_disk_error')
    return tuple(states), (st.st_dev, st.st_ino, st.st_size)


def read_sample(ci_uuid):
    before = inventory(ci_uuid)
    result = subprocess.run([sys.executable, '-I', '-B', str(Path(observe.__file__).resolve()),
                             str(30 * observe.GIB)], stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=180, env=observe.ENV)
    require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 65536, 'observer_failed')
    lines = result.stdout.decode('ascii').splitlines()
    require(0 < len(lines) <= 400 and lines[0] == 'parent_capacity_version=1'
            and lines[-2:] == ['problems=none', 'parent_capacity_ok=true'], 'raw_capacity')
    require([line for line in lines if line.startswith('threshold_bytes=')] ==
            ['threshold_bytes=%d threshold_gib=30.0' % (30 * observe.GIB)], 'observer_threshold')
    filesystems = {}
    for line in lines:
        if not line.startswith('fs_margin '):
            continue
        row = re.fullmatch(r'fs_margin dev=(\d+:\d+) avail_bytes=(\d+) remaining_growth_bytes=(\d+) '
                           r'margin_bytes=(-?\d+) margin_gib=-?\d+\.\d', line)
        require(row and row[1] not in filesystems, 'filesystem_inventory')
        available, growth, margin = map(int, row.groups()[1:])
        require(margin == available - growth, 'margin_arithmetic')
        filesystems[row[1]] = (available, margin)
    require(filesystems and observe.devname(before[1][0]) in filesystems, 'missing_filesystem')
    projected = min(x[1] for x in filesystems.values())
    require([line for line in lines if line.startswith('margin_bytes=')] ==
            ['margin_bytes=%d margin_gib=%s' % (projected, observe.gib(projected))],
            'observer_margin')
    # Preserve stable disk identities without treating normal allocation growth as drift.
    disks = {}
    seen = {before[1][:2]}
    for line in lines:
        if not line.startswith('disk role=') or ' readonly=no ' not in line:
            continue
        fields = dict(item.split('=', 1) for item in line.split()[1:])
        key = fields['role'], fields['target']
        require(key not in disks and fields['dev'] in filesystems and fields['symlink'] == 'no',
                'disk_inventory')
        st = os.lstat(fields['path'])
        identity = (st.st_dev, st.st_ino)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and identity not in seen
                and observe.devname(st.st_dev) == fields['dev'], 'disk_identity')
        seen.add(identity)
        disks[key] = (fields['path'], identity, fields['format'], fields['virtual_bytes'])
    require(set(disks) == {(role, disk) for role in ('lab01', 'lab02') for disk in ('vda', 'vdb')},
            'lab_disk_set')
    domains = tuple(line for line in lines if line.startswith('domain role='))
    require(len(domains) == 2 and ' state=shut_off ' in domains[0] and ' state=running ' in domains[1],
            'observer_guest_state')
    memory = re.findall(r'^MemAvailable:\s*([0-9]+) kB$', Path('/proc/meminfo').read_text(), re.MULTILINE)
    require(len(memory) == 1, 'parent_memory')
    require(inventory(ci_uuid) == before, 'guest_changed_during_check')
    fingerprint = (before, domains, tuple(sorted(filesystems)), tuple(sorted(disks.items())))
    return Sample(fingerprint, min(x[0] for x in filesystems.values()), projected, int(memory[0]) * 1024)


def elapsed():
    # Linux CLOCK_MONOTONIC pauses during system suspend. Time asleep
    # consumes both the freshness interval and the cleanup budget.
    if hasattr(time, 'CLOCK_BOOTTIME'):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class CapacityWindow:
    """Call check immediately before each unit and periodically during long work."""

    def __init__(self, ci_uuid, memory_floor_bytes, expires_at, max_gap_seconds):
        require(type(memory_floor_bytes) is int and memory_floor_bytes > 0, 'memory_floor')
        require(type(max_gap_seconds) is int and 0 < max_gap_seconds <= 300, 'sampling_gap')
        now = time.time()
        require(type(expires_at) in (int, float) and math.isfinite(expires_at)
                and now < expires_at <= now + 48 * 3600, 'window')
        self.ci_uuid = ci_uuid
        self.memory_floor = memory_floor_bytes
        self.expires = expires_at
        self.deadline = elapsed() + (expires_at - now)
        self.gap = max_gap_seconds
        self.last = self.baseline = None
        self.stopped = False

    def run_units(self, units):
        """Check each bounded unit and settlement. Never relaunch a failed unit."""
        for unit in units:
            sample = self.check()
            try:
                unit(sample)
            except BaseException:
                self.stopped = True
                raise
        return self.check()

    def check(self):
        require(not self.stopped, 'window_stopped')
        self.stopped = True  # Any exception or interrupted observer latches the stop.
        start = elapsed()
        require(start < self.deadline and time.time() < self.expires, 'window_expired')
        require(self.last is None or 0 <= start - self.last <= self.gap, 'missed_check')
        try:
            sample = read_sample(self.ci_uuid)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            raise StopWork('observer_unavailable') from None
        end = elapsed()
        require(end < self.deadline and time.time() < self.expires, 'window_expired')
        require(0 <= end - start <= self.gap and
                (self.last is None or end - self.last <= self.gap), 'stale_check')
        require(self.baseline is None or self.baseline == sample.inventory, 'inventory_changed')
        require(sample.available >= 100 * observe.GIB, 'actual_free')
        require(sample.projected >= 30 * observe.GIB, 'projected_free')
        require(sample.memory >= self.memory_floor, 'available_memory')
        self.last, self.baseline = start, sample.inventory
        self.stopped = False
        return sample
