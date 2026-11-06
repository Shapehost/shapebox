#!/usr/bin/env python3
"""Bounded raw ext4 clone experiment on the isolated lab XFS filesystem."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time
import uuid

from boot_smoke import BASE, digest

SIZE = 32 * 1024**2


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout


def stats(path):
    value = path.stat()
    return {'bytes': value.st_size, 'allocated_bytes': value.st_blocks * 512,
            'sha256': digest(path)}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    require(run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() == 'xfs', 'XFS required')
    # Share both locks: never disturb cycle qualification or another lab experiment.
    locks = []
    for name in ('checkpoint-cycles.lock', 'boot-smoke.lock'):
        lock = open(BASE / name, 'a')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks.append(lock)
    require(shutil.disk_usage(BASE).free >= 1024**3, 'Require 1 GiB free space')
    ident = 'storage-' + uuid.uuid4().hex[:12]
    work = BASE / 'runs' / ident
    report = BASE / 'reports' / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    result = {'id': ident, 'passed': False, 'harness_sha256': digest(__file__),
              'headroom_before_bytes': shutil.disk_usage(BASE).free, 'timings_seconds': {},
              'semantics': 'offline disk generations only; no RAM or device-state checkpoint'}
    def interrupted(signum, frame):
        raise RuntimeError('Storage experiment interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    started = time.monotonic()
    def timed(name, fn):
        before = time.monotonic()
        value = fn()
        result['timings_seconds'][name] = round(time.monotonic() - before, 6)
        return value
    try:
        seed = work / 'seed.ext4'
        with open(seed, 'wb') as stream:
            stream.truncate(SIZE)
        timed('mkfs', lambda: run('mkfs.ext4', '-q', '-F', str(seed)))
        marker = work / 'marker'
        marker.write_text('generation-zero\n')
        run('debugfs', '-w', '-R', 'write ' + str(marker) + ' /generation', str(seed))
        require(run('debugfs', '-R', 'cat /generation', str(seed)).strip() == 'generation-zero', 'Seed marker failed')
        result['seed'] = stats(seed)
        clone = work / 'clone.ext4'
        full = work / 'full.ext4'
        timed('reflink', lambda: run('cp', '--reflink=always', str(seed), str(clone)))
        timed('full_copy', lambda: run('cp', '--reflink=never', '--sparse=never', str(seed), str(full)))
        result['clone_before'] = stats(clone)
        result['full_copy'] = stats(full)
        require(result['clone_before']['sha256'] == result['seed']['sha256'] == result['full_copy']['sha256'], 'Initial clone hash mismatch')
        # debugfs touches only a fresh offline clone. Populate 4 MiB to force COW.
        payload = work / 'payload'
        payload.write_bytes(bytes(range(256)) * (4 * 1024**2 // 256))
        timed('clone_write', lambda: run('debugfs', '-w', '-R', 'write ' + str(payload) + ' /payload', str(clone)))
        marker.write_text('generation-one\n')
        run('debugfs', '-w', '-R', 'rm /generation', str(clone))
        run('debugfs', '-w', '-R', 'write ' + str(marker) + ' /generation', str(clone))
        require(run('debugfs', '-R', 'cat /generation', str(clone)).strip() == 'generation-one', 'Writable clone marker failed')
        extracted = work / 'extracted'
        run('debugfs', '-R', 'dump /payload ' + str(extracted), str(clone))
        result['payload_sha256'] = digest(payload)
        result['extracted_payload_sha256'] = digest(extracted)
        require(result['extracted_payload_sha256'] == result['payload_sha256'], 'Clone payload mismatch')
        result['clone_after'] = stats(clone)
        require(result['clone_after']['sha256'] != result['seed']['sha256'], 'Clone write did not change image')
        require(digest(seed) == result['seed']['sha256'] and digest(full) == result['full_copy']['sha256'], 'Clone write changed another generation')
        require(run('debugfs', '-R', 'cat /generation', str(seed)).strip() == 'generation-zero', 'Seed generation changed')
        require(result['clone_after']['allocated_bytes'] > result['clone_before']['allocated_bytes'], 'Clone allocated size did not grow')
        for path in (seed, clone, full):
            run('e2fsck', '-fn', str(path))
        def flush_images():
            for path in (seed, clone, full):
                fd = os.open(path, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        timed('fsync_all_images', flush_images)
        require(result['full_copy']['allocated_bytes'] >= SIZE, 'Full copy unexpectedly sparse')
        result['headroom_after_write_bytes'] = shutil.disk_usage(BASE).free
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        try:
            shutil.rmtree(work)
            result['cleanup_verified'] = not work.exists()
        except BaseException as exc:
            result['passed'] = False
            result['cleanup_error'] = repr(exc)
        result['total_seconds'] = round(time.monotonic() - started, 6)
        result['headroom_after_cleanup_bytes'] = shutil.disk_usage(BASE).free
        with open(report / 'result.json', 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps(result, indent=2), flush=True)
        if result.get('cleanup_error'):
            raise RuntimeError('Storage cleanup incomplete')


if __name__ == '__main__':
    main()
