"""Explicit Android managed-checkpoint admission contract; never changes quotas."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil

MIB = 1024**2
SHAPE = dict(version=1, vcpus=2, memory_mib=4096, overhead_mib=2048,
             disk_mib=12288, snapshot_mib=12288, pids_max=2048)
SHAPE_SHA = hashlib.sha256(json.dumps(SHAPE, separators=(',', ':')).encode()).hexdigest()


def resources(cycles):
    if type(cycles) is not int or cycles not in (2, 100):
        raise ValueError('Android acceptance requires exactly 2 or 100 cycles')
    # Collection occurs only after the successor is running: two stores coexist.
    checkpoint = 3*(SHAPE['memory_mib']+SHAPE['disk_mib']+64)
    machine_disk = SHAPE['disk_mib']+SHAPE['snapshot_mib']
    runtime = dict(vcpus=2*SHAPE['vcpus'], memory_mib=2*(SHAPE['memory_mib']+SHAPE['overhead_mib']),
                   disk_mib=2*machine_disk+2*checkpoint)
    qualification = dict(vcpus=SHAPE['vcpus'], memory_mib=SHAPE['memory_mib']+SHAPE['overhead_mib'],
                         disk_mib=machine_disk)
    total_disk = runtime['disk_mib']+qualification['disk_mib']
    return dict(cycles=cycles, shape=dict(SHAPE), shape_sha256=SHAPE_SHA,
                runtime_capacity=runtime, project_quota=dict(machines=2, **runtime),
                qualification_reserve=qualification, retained_checkpoint_peak=2,
                per_checkpoint_mib=checkpoint, helper_total_disk_mib=total_disk,
                # Additional free space, beyond already-existing immutable assets:
                # helper obligations, one full failed pair, and a 16GiB margin.
                required_free_bytes=(total_disk+SHAPE['disk_mib']+16384)*MIB,
                required_available_memory_bytes=(runtime['memory_mib']+qualification['memory_mib']+2560)*MIB,
                required_vcpus=runtime['vcpus']+qualification['vcpus'],
                requires_historical_collection=True, requires_exec_retirement=True)


def measure_local(workspace):
    """Measure the fixture process and filesystem, never the physical backing host."""
    lines = Path('/proc/meminfo').read_text().splitlines()
    fields = [line for line in lines if line.startswith('MemAvailable:')]
    if len(fields) != 1 or not re.fullmatch(r'MemAvailable:\s+[0-9]+\s+kB', fields[0]):
        raise ValueError('Unconfirmed Android available_memory_bytes')
    return dict(free_bytes=shutil.disk_usage(workspace).free,
                available_memory_bytes=int(fields[0].split()[1])*1024,
                vcpus=len(os.sched_getaffinity(0)))


def local_headroom(observed, expected):
    """Only these three fields are measured. Quotas are configured separately."""
    return {key: observed[key] - expected['required_'+key]
            for key in ('free_bytes', 'available_memory_bytes', 'vcpus')}


def admit(observed, cycles):
    expected = resources(cycles)
    for key in ('runtime_capacity', 'project_quota', 'qualification_reserve'):
        values = observed.get(key)
        if not isinstance(values, dict) or values != expected[key] or any(type(v) is not int for v in values.values()):
            raise ValueError('Android '+key+' differs from reviewed contract')
    for key, required in [('free_bytes', expected['required_free_bytes']),
                          ('available_memory_bytes', expected['required_available_memory_bytes']),
                          ('vcpus', expected['required_vcpus'])]:
        if type(observed.get(key)) is not int or observed[key] < required:
            raise ValueError('Insufficient Android '+key)
    if observed.get('historical_collection') is not True or observed.get('exec_retirement') is not True:
        raise ValueError('Managed Android requires collected-checkpoint and exec-retirement product dependencies')
    return expected


def validate_input_paths(*paths):
    """Check distinct Linux path spellings before reading or binding inputs."""
    for path in paths:
        if not isinstance(path, str) or '\x00' in path:
            raise ValueError('Noncanonical Android input')
        # JSON may carry isolated surrogate escapes that Linux would
        # map back to the bytes of another UTF-8 name via surrogateescape.
        path.encode('utf-8', errors='strict')
        p = PurePosixPath(path)
        # PurePosixPath preserves exactly two leading slashes. On Linux
        # that spelling aliases the same file under a single slash.
        if p.anchor != '/' or not p.name or str(p) != path or '..' in p.parts:
            raise ValueError('Noncanonical Android input')
    if len(set(paths)) != len(paths):
        raise ValueError('Android artifact paths overlap')


def bind_profile(base, *, kernel_path, kernel_sha256, root_path, root_sha256,
                 data_path, data_sha256, guest_profile_sha256):
    """Bind reviewed immutable inputs; no filesystem mutation or qualification."""
    from android_persistent_acceptance import KERNEL_SHA, PROFILE, canonical
    import copy
    values = (root_sha256, data_sha256, guest_profile_sha256)
    if kernel_sha256 != KERNEL_SHA or any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in values):
        raise ValueError('Unpinned Android artifacts')
    if guest_profile_sha256 != hashlib.sha256(canonical(PROFILE)).hexdigest():
        raise ValueError('Foreign guest Android profile')
    validate_input_paths(kernel_path, root_path, data_path)
    if base.get('persistent_network_mode', '') not in ('', 'isolated_no_nic') or base.get('preview_ports'):
        raise ValueError('Managed Android external networking is not qualified')
    result = copy.deepcopy(base)
    result.update(runtime_profile=dict(SHAPE), runtime_profile_sha256=SHAPE_SHA,
                  kernel=dict(path=kernel_path, sha256=kernel_sha256),
                  rootfs=dict(path=root_path, sha256=root_sha256),
                  data_disk=dict(path=data_path, sha256=data_sha256),
                  android_boot=dict(version=1, guest_profile_sha256=guest_profile_sha256,
                                    kernel_sha256=kernel_sha256, rootfs_sha256=root_sha256,
                                    data_disk_sha256=data_sha256))
    return result
