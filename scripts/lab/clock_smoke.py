#!/usr/bin/env python3
"""Guest-only wall-clock skew and correction test in the isolated M0 VM."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import time
import uuid

from boot_smoke import BASE, RUNTIME, PINS, BUSYBOX_SHA, digest, run
from checkpoint_smoke import Runtime, build_source, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guest-agent', type=Path, required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    require(run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() == 'xfs', 'XFS required')
    require(shutil.disk_usage(BASE).free >= 4 * 1024**3, 'Require 4 GiB free')
    locks = []
    for name in ('checkpoint-cycles.lock', 'boot-smoke.lock'):
        lock = open(BASE / name, 'a')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks.append(lock)
    for name, expected in PINS.items():
        require(digest(RUNTIME / name) == expected, 'Runtime checksum mismatch')
    require(digest('/usr/bin/busybox') == BUSYBOX_SHA, 'BusyBox checksum mismatch')
    pins = json.loads(Path(__file__).with_name('artifacts.json').read_text())
    kernel = BASE / 'artifacts' / pins['kernel']['filename']
    require(digest(kernel) == pins['kernel']['sha256'], 'Kernel checksum mismatch')
    require(args.guest_agent.is_file(), 'Build static guest-agent first')
    ident = 'clock-' + uuid.uuid4().hex[:12]
    report = BASE / 'reports' / ident
    work = BASE / 'runs' / ident
    report.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    result = {'id': ident, 'passed': False, 'kernel': pins['kernel'],
              'input_sha256': {str(path): digest(path) for path in (
                  Path(__file__), Path(__file__).with_name('checkpoint_smoke.py'),
                  Path(__file__).with_name('boot_smoke.py'), args.guest_agent)},
              'scope': 'guest CLOCK_REALTIME only; cold boot skew/correction, no checkpoint claim'}
    runtime = None
    started = time.monotonic()
    outer_before = time.time()
    def interrupted(signum, frame):
        raise RuntimeError('Interrupted; scoped cleanup required')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        runtime = Runtime(ident, work, report)
        build_source(runtime, kernel, args.guest_agent)
        runtime.launch(boot=True)
        ready = runtime.ready()
        require('clock-sync-v1' in ready.get('capabilities', []), 'Missing clock capability')
        result['ready'] = ready
        def set_clock(name, offset):
            seconds, nanos = divmod(time.time_ns() + offset * 1000000000, 1000000000)
            value = {'unix_seconds': seconds, 'nanoseconds': nanos}
            response = runtime.request({'version': 1, 'id': name, 'op': 'clock_sync', 'clock': value})
            require(response.get('clock') == value, 'Clock acknowledgement mismatch')
            # The only clock mutation travels over the jailed guest vsock.
            before = time.time()
            guest = int(runtime.execute('/bin/busybox', 'date', '+%s'))
            after = time.time()
            require(after - before <= 3, 'Clock observation exceeded skew budget')
            measured_skew = guest - (before + after) / 2
            require(abs(measured_skew - offset) <= 3, 'Unexpected guest clock skew')
            result[name] = {'response': response, 'guest_unix_seconds': guest,
                            'host_before': before, 'host_after': after,
                            'offset_seconds': offset, 'measured_skew_seconds': measured_skew}
        set_clock('intentional_skew', -3600)
        set_clock('correction', 0)
        # Detect an unexpected outer clock step without ever setting that clock.
        elapsed = time.monotonic() - started
        result['outer_clock_step_seconds'] = time.time() - outer_before - elapsed
        require(abs(result['outer_clock_step_seconds']) <= 3, 'Outer clock stepped during test')
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        errors = []
        if runtime is not None:
            try:
                runtime.cleanup()
            except BaseException as exc:
                errors.append('runtime: ' + repr(exc))
        if not errors:
            try:
                shutil.rmtree(work)
            except BaseException as exc:
                errors.append('work: ' + repr(exc))
        result['cleanup_verified'] = not errors and not work.exists()
        result['total_seconds'] = round(time.monotonic() - started, 6)
        if errors:
            result['passed'] = False
            result['cleanup_errors'] = errors
        with open(report / 'result.json', 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps(result, indent=2), flush=True)
        if errors:
            raise RuntimeError('Clock test cleanup incomplete; retain runtime files')


if __name__ == '__main__':
    main()
